"""Phase 1 of agent mode: target modes, the v0.1 -> v1 migration, enrollment tokens, agents."""

import json
import sqlite3
from types import SimpleNamespace

import pytest

from spoor import answerkey
from spoor.db import ENROLL_TOKEN_TTL_S, SCHEMA_VERSION, Database, hash_token
from spoor.modes import AGENT, AGENTLESS, DEFAULT_MODE, RUN_AS_SERVICE_ACCOUNT, RUN_AS_SYSTEM

# The two tables that gained a column, exactly as v0.1 created them.
V01_SCHEMA = """
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, host TEXT NOT NULL,
    username TEXT NOT NULL, domain TEXT NOT NULL DEFAULT '', password_enc TEXT NOT NULL,
    created_at REAL NOT NULL, preflight_status TEXT NOT NULL DEFAULT 'unknown',
    preflight_json TEXT, preflight_at REAL
);
CREATE TABLE campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT, seed INTEGER NOT NULL, profile TEXT NOT NULL,
    target_id INTEGER NOT NULL, target_name TEXT NOT NULL, target_host TEXT NOT NULL,
    trigger TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL, finished_at REAL,
    revealed_at REAL, forwarded_at REAL, settings_json TEXT NOT NULL
);
"""


def test_v01_database_migrates_existing_targets_to_agentless(tmp_path, vault):
    path = tmp_path / "spoor.db"
    old = sqlite3.connect(path)
    old.executescript(V01_SCHEMA)
    old.execute(
        "INSERT INTO targets(name, host, username, password_enc, created_at, preflight_status) "
        "VALUES ('win10', '192.168.56.10', 'svc', ?, 1, 'pass')",
        (vault.encrypt("Passw0rd!"),),
    )
    old.execute(
        "INSERT INTO campaigns(seed, profile, target_id, target_name, target_host, trigger, "
        "status, created_at, settings_json) VALUES (1,'p',1,'win10','192.168.56.10','manual',"
        "'completed',1,'{}')"
    )
    old.execute("INSERT INTO settings VALUES ('wizard_done', 'true')")
    old.commit()
    old.close()

    db = Database(path, vault)
    (target,) = db.list_targets()
    assert target.mode == AGENTLESS and not target.is_agent
    assert db.credentials(target).password.reveal() == "Passw0rd!"  # untouched
    assert db.get_campaign(1)["mode"] == AGENTLESS
    assert db.query_one("PRAGMA user_version")["user_version"] == SCHEMA_VERSION
    db.close()

    again = Database(path, vault)  # migrating twice is a no-op
    assert again.list_targets()[0].mode == AGENTLESS
    again.close()


def test_database_from_the_first_agent_build_gains_checkin_columns(tmp_path, vault):
    """The thin-slice build created `agents` without the check-in columns."""
    path = tmp_path / "spoor.db"
    db = Database(path, vault)
    tid = db.add_agent_target(name="w", host="192.168.56.11", now=1)
    db.close()
    old = sqlite3.connect(path)
    for column in ("checkin_at", "latency_ms", "skew_s", "ip_problem"):
        old.execute(f"ALTER TABLE agents DROP COLUMN {column}")
    old.commit()
    old.close()

    db = Database(path, vault)
    agent = db.create_agent(target_id=tid, run_as="SYSTEM", secret="s", hostname="w",
                            ip="192.168.56.11", source_ip="192.168.56.11", source_verified=True,
                            os="", elevated=True, now=2)  # fmt: skip
    assert agent.ip_problem is None and agent.checkin_at is None
    db.close()


def test_new_targets_default_to_agent_mode_and_carry_no_credentials(db):
    assert DEFAULT_MODE == AGENT
    tid = db.add_agent_target(name="win11-1", host="192.168.56.11", now=1)
    t = db.get_target(tid)
    assert t.mode == AGENT and t.is_agent
    assert t.username == "" and db.credentials(t).password.reveal() == ""
    # The agentless constructor stays agentless.
    t2 = db.get_target(
        db.add_target(name="w", host="192.168.56.12", username="u", password="p", domain="", now=1)
    )
    assert t2.mode == AGENTLESS


def test_enrollment_token_is_single_use_hashed_and_scoped(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=100)
    token = db.create_enrollment_token(tid, RUN_AS_SERVICE_ACCOUNT, now=100)
    assert len(token) >= 32
    # Only a hash is stored: the token itself appears nowhere in the table.
    rows = db.query("SELECT * FROM enrollment_tokens")
    assert rows[0]["token_hash"] == hash_token(token)
    assert token not in json.dumps(rows)

    assert db.peek_enrollment_token(token, now=101)["target_id"] == tid
    assert db.peek_enrollment_token(token, now=101) is not None  # peeking doesn't use it
    used = db.consume_enrollment_token(token, now=102)
    assert used["target_id"] == tid and used["run_as"] == RUN_AS_SERVICE_ACCOUNT
    assert db.consume_enrollment_token(token, now=103) is None  # single use
    assert db.peek_enrollment_token(token, now=103) is None
    assert db.consume_enrollment_token("", now=103) is None
    assert db.consume_enrollment_token("not-a-token", now=103) is None


def test_enrollment_token_expires_after_an_hour(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=0)
    token = db.create_enrollment_token(tid, RUN_AS_SYSTEM, now=0)
    assert db.pending_enrollment(tid, now=ENROLL_TOKEN_TTL_S - 1) is not None
    assert db.consume_enrollment_token(token, now=ENROLL_TOKEN_TTL_S) is None
    assert db.pending_enrollment(tid, now=ENROLL_TOKEN_TTL_S) is None


def test_new_token_revokes_the_previous_unused_one(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=0)
    first = db.create_enrollment_token(tid, RUN_AS_SERVICE_ACCOUNT, now=0)
    second = db.create_enrollment_token(tid, RUN_AS_SERVICE_ACCOUNT, now=1)
    assert db.consume_enrollment_token(first, now=2) is None
    assert db.consume_enrollment_token(second, now=2) is not None


def test_enrollment_token_validates_run_as_and_dies_with_its_target(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=0)
    with pytest.raises(ValueError):
        db.create_enrollment_token(tid, "Administrator", now=0)
    token = db.create_enrollment_token(tid, RUN_AS_SYSTEM, now=0)
    db.delete_target(tid)
    assert db.consume_enrollment_token(token, now=1) is None


def enroll(db, tid, now=10.0, **overrides):
    fields = dict(
        target_id=tid,
        run_as=RUN_AS_SERVICE_ACCOUNT,
        secret="c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA==",
        hostname="WIN11-1",
        ip="192.168.56.11",
        source_ip="192.168.56.11",
        source_verified=True,
        os="Windows 11 Pro 10.0.22631",
        elevated=True,
        now=now,
    )
    return db.create_agent(**(fields | overrides))


def test_agent_secret_is_encrypted_at_rest_and_never_in_repr(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=0)
    agent = enroll(db, tid)
    raw = db.query_one("SELECT secret_enc FROM agents")["secret_enc"]
    assert "c2VjcmV0" not in raw
    assert db.agent_secret(agent) == b"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA=="
    assert "c2VjcmV0" not in repr(agent) and raw not in repr(agent)
    assert db.agent_by_uid(agent.agent_uid).target_id == tid
    assert db.agent_by_uid("nope") is None


def test_reenrolling_replaces_the_old_agent(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=0)
    old = enroll(db, tid, now=10)
    new = enroll(db, tid, now=20)
    assert old.agent_uid != new.agent_uid
    assert db.agent_by_uid(old.agent_uid).status == "replaced"
    assert db.current_agent(tid).agent_uid == new.agent_uid
    db.set_agent_status(new.id, "removed")
    assert db.current_agent(tid) is None


def test_nat_enrollment_is_recorded(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=0)
    agent = enroll(db, tid, source_ip="172.17.0.1", source_verified=False)
    assert agent.source_verified == 0 and agent.source_ip == "172.17.0.1"


def test_agent_goes_stale_after_missed_polls(db):
    tid = db.add_agent_target(name="a", host="192.168.56.11", now=0)
    agent = enroll(db, tid, now=100)
    assert not agent.is_stale(now=159, poll_max=20, stale_polls=3)
    assert agent.is_stale(now=161, poll_max=20, stale_polls=3)
    db.touch_agent(agent.id, now=160)
    assert not db.agent_by_uid(agent.agent_uid).is_stale(now=161, poll_max=20, stale_polls=3)
    db.set_agent_posture(agent.id, {"elevated": True, "scriptblock": 1})
    assert db.agent_by_uid(agent.agent_uid).posture["scriptblock"] == 1


def test_campaign_and_answer_key_record_the_mode(db):
    tid = db.add_agent_target(name="win11-1", host="192.168.56.11", now=0)
    plan = SimpleNamespace(seed=7, profile="commodity-loader", target_id=tid, steps=[])
    cid = db.create_campaign(plan, db.get_target(tid), {}, "manual", now=1)
    assert db.get_campaign(cid)["mode"] == AGENT
    key = answerkey.build(db, cid, require_revealed=False)
    assert key["campaign"]["mode"] == AGENT


def test_agent_settings_have_safe_defaults(db):
    s = db.get_settings()
    assert (s["agent_poll_min"], s["agent_poll_max"]) == (10, 20)
    assert s["agent_stale_polls"] == 3 and s["agent_expiry_days"] == 7
    assert s["paused"] is True and s["allow_system_changes"] is False  # rule 5 unchanged
