"""Preflight v2 through the app: the sink's preflight route, the agent's sink probe at
check-in, stale agents, "Network test only", and what the panel and Targets page show."""

import json
import re

from spoor.executors.base import DONE, Result
from spoor.hops import SpoorSide
from spoor.preflight import POSTURE_SCRIPT, SmbProbe
from tests.agent_lab import enrolled_agent

TOKEN = "0123456789abcdef"


def report(db, tid) -> dict:
    return db.get_target(tid).preflight_report


def rows(db, tid) -> dict:
    return {c["id"]: c for c in report(db, tid)["checks"]}


# ---------------------------------------------------------------------- sink route
def test_sink_preflight_route_records_the_hit(lab_app, admin):
    db = lab_app.state.db
    assert not db.preflight_hit(TOKEN)
    assert admin.get(f"/sink/preflight/{TOKEN}").status_code == 204
    assert db.preflight_hit(TOKEN)
    assert admin.get("/sink/preflight/0123").status_code == 422  # tokens are 16 hex
    assert admin.get(f"/sink/beacon/{TOKEN[:8]}").status_code == 204
    assert not db.preflight_hit(TOKEN[:8])  # only preflight hits count


# ---------------------------------------------------------------------- agent sink probe
def test_agent_sink_probe_marks_the_sink_reachable(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    assert db.get_target(tid).sink_reachable is None  # enrollment alone doesn't test it
    agent.checkin()
    assert db.get_target(tid).sink_reachable == 1
    rep = report(db, tid)
    assert rep["mode"] == "agent" and rep["status"] == "pass"
    assert rep["verdict"]["text"].startswith("The agent is healthy")
    assert rows(db, tid)["reverse"]["status"] == "pass"
    texts = [p["text"] for p in rep["paths"]]
    assert (
        "WIN11-1 (192.168.56.11) ──✓──▶ network ──✓ polled 0 s ago──▶ Spoor (192.168.56.2:8000)"
        in texts
    )
    assert any("Spoor sink (192.168.56.2:8000)" in t and "reached" in t for t in texts)


def test_agent_sink_probe_through_a_proxy_is_not_reachable(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin(sink_probe=agent.sink_probe(reach=False, result="ok"))  # a proxy said 200
    assert db.get_target(tid).sink_reachable == 0
    rep = report(db, tid)
    assert rep["status"] == "warn" and rep["verdict"]["where"] == "target"
    assert "add 192.168.56.2 to its bypass list" in rep["verdict"]["text"]
    assert "offline variants" in rep["verdict"]["text"]


def test_agent_sink_probe_needs_a_real_token(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    for bad in ({"token": "nothex!", "result": "ok"}, {"token": TOKEN, "result": "rm -rf"}, "x"):
        agent.checkin(sink_probe=bad)
        assert "sink" not in db.current_agent(tid).posture
        assert db.get_target(tid).sink_reachable == 1  # an unusable probe changes nothing


def test_stale_agent_recheck_points_at_the_path_back_to_spoor(admin, lab_app, clock):
    db = lab_app.state.db
    tid, agent = enrolled_agent(lab_app, admin, clock)
    agent.checkin()
    clock.advance(20 * 3 + 30)  # three slowest polls missed
    html = admin.post(f"/targets/{tid}/preflight", headers={"HX-Request": "true"}).text
    rep = report(db, tid)
    assert rep["verdict"]["where"] == "network"
    assert "hasn't checked in for 90 s" in rep["verdict"]["text"]
    assert rep["paths"][0]["text"].startswith("WIN11-1 (192.168.56.11) ──✗ no check-in for 90 s")
    fixes = {f["id"]: f for f in rep["fixes"]}
    assert (
        "-LocalPort 8000 -RemoteAddress '192.168.56.11'"
        in fixes["spoor_host_firewall"]["snippets"][0]["code"]
    )
    assert fixes["network_rules"]["table"][0]["direction"] == "target → Spoor"
    assert "hop-row" in html and "data-copy-target" in html and "Network test only" not in html
    assert lab_app.state.fake.calls == []


# ---------------------------------------------------------------------- agentless, via the UI
def agentless_target(lab_app, tid_name="win10-1"):
    return lab_app.state.db.add_target(
        name=tid_name, host="192.168.56.10", username="u", password="p", domain="", now=1
    )


def healthy(db):
    def responder(target, shell, command):
        if command == POSTURE_SCRIPT:
            return Result(DONE, 0, json.dumps({"utc": "", "scriptblock": 1, "cmdline": 1}))
        m = re.search(r"/sink/preflight/([0-9a-f]{16})", command)
        if m:
            db.record_hit(kind="preflight", token=m.group(1), remote_addr=target.address,
                          user_agent="", size=0, now=0)  # fmt: skip
            return Result(DONE, 0, '{"result":"ok","detail":"HTTP 204"}')
        return Result(DONE, 0, "lab\\u")

    return responder


def test_full_preflight_records_the_sink_and_renders_the_diagram(admin, lab_app):
    db = lab_app.state.db
    tid = agentless_target(lab_app)
    lab_app.state.fake.responder = healthy(db)
    lab_app.state.preflight_overrides = {
        "port_probe": lambda addr, port: "timeout" if port == 135 else "connected",
        "smb_probe": lambda addr, creds: SmbProbe(True, True),
    }
    html = admin.post(f"/targets/{tid}/preflight", headers={"HX-Request": "true"}).text
    t = db.get_target(tid)
    assert t.sink_reachable == 1
    assert t.preflight_status == "warn"  # WMI's RPC port is dropped by the host firewall
    assert "Spoor (192.168.56.2)" in html and "hop-fail" in html
    assert "Target: Windows Firewall" in html and "Spoor RPC Endpoint Map" in html
    assert 'data-copy-target="fx-' in html
    script = admin.get(f"/targets/{tid}/fix-script.ps1").text
    assert "RPCEPMap" in script


def test_network_test_only_never_logs_in_and_keeps_an_earlier_pass(admin, lab_app):
    db = lab_app.state.db
    tid = agentless_target(lab_app)
    db.set_preflight(tid, "pass", [], 1)
    lab_app.state.preflight_overrides = {"port_probe": lambda addr, port: "connected"}
    html = admin.post(f"/targets/{tid}/preflight?network_only=true").text
    assert lab_app.state.fake.calls == []
    t = db.get_target(tid)
    assert t.preflight_report["network_only"] and t.preflight_status == "pass"
    assert t.sink_reachable is None  # the reverse path wasn't tested
    assert "network test only" in html

    lab_app.state.preflight_overrides = {"port_probe": lambda addr, port: "timeout"}
    admin.post(f"/targets/{tid}/preflight?network_only=true")
    assert db.get_target(tid).preflight_status == "fail"


def test_targets_page_flags_spoor_side_problems(admin, lab_app):
    agentless_target(lab_app)
    assert "Spoor side:" not in admin.get("/targets").text
    lab_app.state.spoor_side = SpoorSide("127.0.0.1", 8000, ["172.18.0.2"], ["192.168.65.254"])
    page = admin.get("/targets").text
    assert "Spoor side: Address targets use for Spoor" in page
    assert "SPOOR_ADVERTISE_HOST is 127.0.0.1" in page
    assert "Docker Desktop" in page and "host&#39;s LAN IP" in page
