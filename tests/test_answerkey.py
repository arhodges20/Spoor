import json

import pytest

from spoor import answerkey
from spoor.executors.base import FakeExecutor, encode_powershell
from spoor.library import load_library
from spoor.scheduler import Scheduler

LIB = load_library()


@pytest.fixture
def campaign(db, config, clock, lab):
    db.update_settings(paused=False, allow_system_changes=True, noise=0.6, linger_min=1)
    fake = FakeExecutor()
    sched = Scheduler(
        db, LIB, config, {"winrm": fake, "wmi": fake}, clock=clock, local_hour=lambda ts: 12
    )
    cid = sched.create_campaign(seed=11)
    for _ in range(500):
        sched.tick(wait=True)
        clock.advance(20)
    return cid


def test_hidden_until_reveal(db, campaign):
    with pytest.raises(answerkey.NotRevealed):
        answerkey.build(db, campaign)
    s = answerkey.summary(db, campaign)
    assert set(s) == {"total_steps", "finished_steps", "pending_steps"}


def test_reveal_records_time_once(db, campaign, clock):
    answerkey.reveal(db, campaign, clock())
    first = db.get_campaign(campaign)["revealed_at"]
    answerkey.reveal(db, campaign, clock() + 100)
    assert db.get_campaign(campaign)["revealed_at"] == first


def test_answer_key_shape(db, campaign, clock):
    key = answerkey.reveal(db, campaign, clock())
    assert key["campaign"]["seed"] == 11
    assert key["campaign"]["persona"]
    row_keys = {
        "time",
        "category",
        "tactic",
        "attack_id",
        "technique",
        "mode",
        "channel",
        "source",
        "target",
        "account",
        "command_as_run",
        "status",
    }
    assert key["timeline"]
    for row in key["timeline"]:
        assert row_keys <= set(row)
        assert row["mode"] == "agentless"  # this campaign ran over WinRM/WMI
        assert row["category"] in ("attack", "noise", "cleanup")
        assert row["source"] == "192.168.56.2"
        assert row["account"] == ".\\spoor-svc"
    assert key["counts"]["attack"] > 0
    json.dumps(key)  # serialisable


def test_command_as_run():
    base = {"command": "whoami", "shell": "powershell_encoded", "channel": "winrm"}
    assert answerkey.command_as_run(base) == (
        "powershell.exe -NoProfile -EncodedCommand " + encode_powershell("whoami")
    )
    assert answerkey.command_as_run({**base, "shell": "cmd", "channel": "wmi"}).startswith(
        "cmd.exe /Q /c whoami 1> \\\\127.0.0.1\\ADMIN$\\"
    )


def test_syslog_messages_rfc5424(db, campaign, clock):
    key = answerkey.reveal(db, campaign, clock())
    msgs = answerkey.syslog_messages(key)
    assert len(msgs) == len(key["timeline"])
    assert msgs[0].startswith("<133>1 ")
    assert "[spoor@32473 campaign=" in msgs[0]


def test_syslog_off_by_default(db, campaign, clock):
    sent = []
    assert not answerkey.maybe_forward(
        db, campaign, "reveal", clock(), sender=lambda *a: sent.append(a)
    )
    assert not sent


def test_syslog_forward_once_on_configured_event(db, campaign, clock):
    db.update_settings(syslog_enabled=True, syslog_host="192.168.56.3", syslog_when="reveal")
    sent = []
    sender = lambda msgs, host, port, proto: sent.append((len(msgs), host, port, proto))  # noqa
    assert not answerkey.maybe_forward(db, campaign, "complete", clock(), sender=sender)
    assert answerkey.maybe_forward(db, campaign, "reveal", clock(), sender=sender)
    assert not answerkey.maybe_forward(db, campaign, "reveal", clock(), sender=sender)
    assert len(sent) == 1 and sent[0][1:] == ("192.168.56.3", 514, "udp")


def test_syslog_refuses_public_destination():
    with pytest.raises(ValueError):
        answerkey.send_syslog(["x"], "8.8.8.8", 514, "udp")
