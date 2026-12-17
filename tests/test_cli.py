"""`spoor doctor`: the preflight v2 engine in a terminal. Fake probes and executors only."""

import io
import json
import re

import pytest

from spoor import cli
from spoor.executors.base import DONE, FakeExecutor, Result
from spoor.hops import SpoorSide
from spoor.preflight import POSTURE_SCRIPT, SmbProbe

SPOOR = SpoorSide("192.168.56.2", 8000, ["172.18.0.2"], [])
HOST = "192.168.56.10"


@pytest.fixture
def lab(db):
    db.update_settings(scope_cidrs=["192.168.56.0/24"])
    return db


def run(db, argv, *, ports=None, executor=None, password="Sup3rS3cret!", color=False):
    args = cli.build_parser().parse_args(["doctor", *argv])
    out = io.StringIO()
    asked: list[str] = []

    def ask(prompt):
        asked.append(prompt)
        return password

    ports = ports or {5985: "connected", 445: "connected", 135: "connected"}
    code = cli.doctor(
        args,
        db=db,
        spoor=SPOOR,
        executors={"winrm": executor or FakeExecutor(), "wmi": executor or FakeExecutor()},
        out=out,
        ask_password=ask,
        color=color,
        port_probe=lambda addr, port: ports[port],
        smb_probe=lambda addr, creds: SmbProbe(True, True),
        resolver=lambda name: [HOST],
    )
    return code, out.getvalue(), asked


def test_network_test_only_prints_the_diagram_and_never_logs_in(lab):
    ex = FakeExecutor()
    ports = {5985: "timeout", 445: "connected", 135: "connected"}
    code, text, asked = run(lab, [HOST], executor=ex, ports=ports)
    assert code == 0 and asked == [] and ex.calls == []
    assert text.startswith("Spoor doctor: 192.168.56.10 (network test only)")
    assert "Spoor (192.168.56.2) ──✗ timeout──▶" not in text
    assert "Spoor (192.168.56.2) ──✓──▶ network ──✗ timeout──▶ 192.168.56.10:5985" in text
    assert "Warning (on the target): 192.168.56.10 is up" in text
    assert "== Target: Windows Firewall ==" in text and "-LocalPort 5985" in text
    assert "Spoor side" in text and "No ping or traceroute" in text
    assert "\033[" not in text  # no colour codes unless writing to a terminal


def test_nothing_answers_exits_1_with_the_network_rule_table(lab):
    code, text, _ = run(lab, [HOST], ports=dict.fromkeys((5985, 445, 135), "timeout"))
    assert code == 1
    assert "Blocked (the network): Nothing reaches 192.168.56.10" in text
    table = text.split("== Network: router / VLAN firewall ==", 1)[1]
    assert re.search(r"Direction\s+Source\s+Destination\s+Proto\s+Port\(s\)\s+For", table)
    assert re.search(
        r"Spoor → target\s+192\.168\.56\.2\s+192\.168\.56\.10\s+TCP\s+135, 445, 5985", table
    )


def test_out_of_scope_is_refused(lab):
    code, text, _ = run(lab, ["10.0.0.5"])
    assert code == 1 and "Blocked (scope)" in text and "outside the scope allowlist" in text


def test_full_check_asks_for_the_password_and_never_prints_it(lab):
    def responder(target, shell, command):
        if command == POSTURE_SCRIPT:
            return Result(DONE, 0, json.dumps({"utc": "", "scriptblock": 1, "cmdline": 1}))
        if "/sink/preflight/" in command:
            return Result(DONE, 0, '{"result":"timeout","detail":"timed out"}')
        return Result(DONE, 0, "lab\\spoor-svc")

    ex = FakeExecutor(responder=responder)
    code, text, asked = run(lab, [HOST, "--user", "LAB\\spoor-svc"], executor=ex)
    assert asked == ["Password for LAB\\spoor-svc on 192.168.56.10: "]
    assert {c["account"] for c in ex.calls} == {"LAB\\spoor-svc"}
    assert "Sup3rS3cret!" not in text
    assert "Login + admin rights" in text and "LAB\\spoor-svc: WinRM login works" in text
    assert "Warning (on the Spoor host): The target's requests to http://192.168.56.2:8000" in text
    assert "== Spoor host: firewall ==" in text and "DOCKER-USER" in text
    assert code == 0  # a blocked reverse path is a warning: campaigns use offline variants


def test_json_output(lab):
    code, text, _ = run(lab, [HOST, "--json"])
    data = json.loads(text)
    assert data["v"] == 2 and data["network_only"] and data["status"] == "unknown"


def test_colour_on_a_terminal(lab):
    _, text, _ = run(lab, [HOST], color=True)
    assert "\033[32m✓" in text


def test_unknown_channel_is_a_usage_error(lab):
    code, text, _ = run(lab, [HOST, "--channels", "winrm,ssh"])
    assert code == 2 and "unknown channel(s): ssh" in text


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("LAB\\u", ("u", "LAB")),
        ("u@lab.local", ("u", "lab.local")),
        (".\\u", ("u", "")),
        ("u", ("u", "")),
    ],  # fmt: skip
)
def test_parse_user(text, want):
    assert cli.parse_user(text) == want


def test_password_is_not_an_option():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["doctor", HOST, "--password", "x"])


def test_missing_host_is_a_usage_error():
    with pytest.raises(SystemExit) as exc:
        cli.build_parser().parse_args(["doctor"])
    assert exc.value.code == 2


def test_console_script_is_declared():
    with open("pyproject.toml") as f:
        text = f.read()
    assert 'spoor = "spoor.cli:main"' in text
