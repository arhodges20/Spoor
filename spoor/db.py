"""SQLite storage: settings, targets, campaigns, steps and sink hits.

Plain ``sqlite3`` on purpose: the schema is small and the SQL is easy to read. One connection
is shared between the web app and the scheduler thread, guarded by a lock. Timestamps are
UNIX epoch floats (UTC); the UI formats them.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import Credentials, Vault
from .library import CHANNELS, PHASES

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL,
    host             TEXT NOT NULL,
    username         TEXT NOT NULL,
    domain           TEXT NOT NULL DEFAULT '',
    password_enc     TEXT NOT NULL,
    created_at       REAL NOT NULL,
    preflight_status TEXT NOT NULL DEFAULT 'unknown',   -- unknown | pass | warn | fail
    preflight_json   TEXT,
    preflight_at     REAL
);

CREATE TABLE IF NOT EXISTS campaigns (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    seed          INTEGER NOT NULL,
    profile       TEXT NOT NULL,
    target_id     INTEGER NOT NULL,
    target_name   TEXT NOT NULL,
    target_host   TEXT NOT NULL,
    trigger       TEXT NOT NULL,                        -- manual | continuous
    status        TEXT NOT NULL,                        -- running | completed | aborted
    created_at    REAL NOT NULL,
    finished_at   REAL,
    revealed_at   REAL,
    forwarded_at  REAL,
    settings_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS steps (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id   INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    idx           INTEGER NOT NULL,
    technique_id  TEXT NOT NULL,
    attack_id     TEXT,
    name          TEXT NOT NULL,
    tactic        TEXT NOT NULL,
    shell         TEXT NOT NULL,
    command       TEXT NOT NULL,
    channel       TEXT NOT NULL,
    is_noise      INTEGER NOT NULL,
    is_cleanup    INTEGER NOT NULL,
    offset_s      REAL NOT NULL,
    due_at        REAL NOT NULL,
    token         TEXT NOT NULL,
    grp           INTEGER NOT NULL,
    ok_exit_codes TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT 'spoor',        -- v0.2: beachhead/pivot host id
    target_id     INTEGER NOT NULL,
    -- pending | dispatched | done | failed | blocked | unreachable | skipped | lost | aborted
    status        TEXT NOT NULL DEFAULT 'pending',
    attempts      INTEGER NOT NULL DEFAULT 0,
    exit_code     INTEGER,
    output        TEXT,
    error         TEXT,
    dispatched_at REAL,
    started_at    REAL,
    finished_at   REAL,
    source_ip     TEXT,
    target_ip     TEXT,
    account       TEXT
);
CREATE INDEX IF NOT EXISTS steps_due ON steps(status, due_at);
CREATE INDEX IF NOT EXISTS steps_campaign ON steps(campaign_id, idx);
CREATE INDEX IF NOT EXISTS steps_token ON steps(token);

CREATE TABLE IF NOT EXISTS sink_hits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    kind        TEXT NOT NULL,                          -- beacon | stage | up | benign
    token       TEXT,
    campaign_id INTEGER,
    step_id     INTEGER,
    remote_addr TEXT,
    user_agent  TEXT,
    bytes       INTEGER NOT NULL DEFAULT 0
);
"""

# Fresh installs start PAUSED with system changes OFF (safety rule 5).
DEFAULT_SETTINGS: dict[str, Any] = {
    "paused": True,
    "allow_system_changes": False,
    # The Dashboard "Get started" card stays until setup is complete and the user dismisses it.
    "onboarding_dismissed": False,
    "scope_cidrs": [],
    "tactics": list(PHASES),
    "channels": list(CHANNELS),
    "difficulty": 2,
    "noise": 0.3,
    "profile": "random",
    "linger_min": 10,
    "frequency_min": 60,
    "active_start": 8,  # hour of day, container local time
    "active_end": 22,
    "next_campaign_at": None,
    "syslog_enabled": False,
    "syslog_host": "",
    "syslog_port": 514,
    "syslog_protocol": "udp",
    "syslog_when": "reveal",  # reveal | complete
}

PENDING = "pending"
DISPATCHED = "dispatched"
FINAL_STATUSES = ("done", "failed", "blocked", "unreachable", "skipped", "lost", "aborted")


@dataclass
class Target:
    id: int
    name: str
    host: str
    username: str
    domain: str
    password_enc: str = field(repr=False)
    created_at: float
    preflight_status: str
    preflight_json: str | None
    preflight_at: float | None

    @property
    def account(self) -> str:
        return f"{self.domain}\\{self.username}" if self.domain else f".\\{self.username}"

    @property
    def preflight(self) -> list[dict]:
        return json.loads(self.preflight_json) if self.preflight_json else []


def _row(cursor: sqlite3.Cursor, row: tuple) -> dict:
    return {col[0]: row[i] for i, col in enumerate(cursor.description)}


class Database:
    def __init__(self, path: Path | str, vault: Vault):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = _row
        self._lock = threading.RLock()
        self.vault = vault
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if str(path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(SCHEMA)

    def __repr__(self) -> str:
        return "Database(...)"

    # ------------------------------------------------------------------ helpers
    def query(self, sql: str, params: Iterable = ()) -> list[dict]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchall()

    def query_one(self, sql: str, params: Iterable = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params: Iterable = ()) -> int:
        """Run a write; returns lastrowid (inserts) or rowcount (updates)."""
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            return cur.lastrowid if sql.lstrip().upper().startswith("INSERT") else cur.rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ settings
    def get_settings(self) -> dict[str, Any]:
        # Keys no longer in DEFAULT_SETTINGS (e.g. the old `wizard_done` gate) are ignored, so
        # databases from earlier versions keep working without a migration.
        stored = {
            r["key"]: json.loads(r["value"])
            for r in self.query("SELECT * FROM settings")
            if r["key"] in DEFAULT_SETTINGS
        }
        return {**DEFAULT_SETTINGS, **stored}

    def update_settings(self, **values: Any) -> dict[str, Any]:
        unknown = set(values) - set(DEFAULT_SETTINGS)
        if unknown:
            raise KeyError(f"unknown settings: {sorted(unknown)}")
        with self._lock:
            for key, value in values.items():
                self._conn.execute(
                    "INSERT INTO settings(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, json.dumps(value)),
                )
        return self.get_settings()

    # ------------------------------------------------------------------ targets
    def add_target(
        self, *, name: str, host: str, username: str, password: str, domain: str, now: float
    ) -> int:
        return self.execute(
            "INSERT INTO targets(name, host, username, domain, password_enc, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (name, host, username, domain, self.vault.encrypt(password), now),
        )

    def update_target(
        self,
        target_id: int,
        *,
        name: str,
        host: str,
        username: str,
        domain: str,
        password: str | None = None,
    ) -> None:
        self.execute(
            "UPDATE targets SET name=?, host=?, username=?, domain=?, "
            "preflight_status='unknown' WHERE id=?",
            (name, host, username, domain, target_id),
        )
        if password:  # blank password in the edit form means "keep the existing one"
            self.execute(
                "UPDATE targets SET password_enc=? WHERE id=?",
                (self.vault.encrypt(password), target_id),
            )

    def delete_target(self, target_id: int) -> None:
        self.execute("DELETE FROM targets WHERE id=?", (target_id,))

    def get_target(self, target_id: int) -> Target | None:
        row = self.query_one("SELECT * FROM targets WHERE id=?", (target_id,))
        return Target(**row) if row else None

    def list_targets(self) -> list[Target]:
        return [Target(**r) for r in self.query("SELECT * FROM targets ORDER BY id")]

    def credentials(self, target: Target) -> Credentials:
        return Credentials(
            username=target.username,
            password=self.vault.decrypt(target.password_enc),
            domain=target.domain,
        )

    def set_preflight(self, target_id: int, status: str, results: list[dict], now: float) -> None:
        self.execute(
            "UPDATE targets SET preflight_status=?, preflight_json=?, preflight_at=? WHERE id=?",
            (status, json.dumps(results), now, target_id),
        )

    # ------------------------------------------------------------------ campaigns
    def create_campaign(
        self, plan, target: Target, settings: dict, trigger: str, now: float
    ) -> int:
        """Store a generated Plan; each step's due time is now + its offset."""
        with self._lock:
            cid = self.execute(
                "INSERT INTO campaigns(seed, profile, target_id, target_name, target_host, "
                "trigger, status, created_at, settings_json) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    plan.seed,
                    plan.profile,
                    target.id,
                    target.name,
                    target.host,
                    trigger,
                    "running",
                    now,
                    json.dumps(settings),
                ),
            )
            for s in plan.steps:
                self.execute(
                    "INSERT INTO steps(campaign_id, idx, technique_id, attack_id, name, tactic, "
                    "shell, command, channel, is_noise, is_cleanup, offset_s, due_at, token, grp, "
                    "ok_exit_codes, source, target_id) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        cid,
                        s.idx,
                        s.technique_id,
                        s.attack_id,
                        s.name,
                        s.tactic,
                        s.shell,
                        s.command,
                        s.channel,
                        int(s.is_noise),
                        int(s.is_cleanup),
                        s.offset_s,
                        now + s.offset_s,
                        s.token,
                        s.group,
                        json.dumps(s.ok_exit_codes),
                        s.source,
                        target.id,
                    ),
                )
        return cid

    def get_campaign(self, campaign_id: int) -> dict | None:
        return self.query_one("SELECT * FROM campaigns WHERE id=?", (campaign_id,))

    def list_campaigns(self, limit: int = 100) -> list[dict]:
        return self.query(
            "SELECT c.*, "
            " (SELECT COUNT(*) FROM steps s WHERE s.campaign_id=c.id) AS total_steps, "
            " (SELECT COUNT(*) FROM steps s WHERE s.campaign_id=c.id "
            "    AND s.status NOT IN ('pending','dispatched')) AS finished_steps "
            "FROM campaigns c ORDER BY c.id DESC LIMIT ?",
            (limit,),
        )

    def campaign_steps(self, campaign_id: int) -> list[dict]:
        return self.query("SELECT * FROM steps WHERE campaign_id=? ORDER BY idx", (campaign_id,))

    def running_campaigns(self) -> list[dict]:
        return self.query("SELECT * FROM campaigns WHERE status='running' ORDER BY id")

    def has_active_attack(self) -> bool:
        """True while any campaign still has attack or noise steps to run."""
        row = self.query_one(
            "SELECT 1 AS x FROM steps WHERE is_cleanup=0 AND status IN ('pending','dispatched') "
            "LIMIT 1"
        )
        return row is not None

    def set_campaign_status(self, campaign_id: int, status: str, now: float | None) -> None:
        self.execute(
            "UPDATE campaigns SET status=?, finished_at=? WHERE id=?", (status, now, campaign_id)
        )

    def mark_revealed(self, campaign_id: int, now: float) -> None:
        self.execute(
            "UPDATE campaigns SET revealed_at=COALESCE(revealed_at, ?) WHERE id=?",
            (now, campaign_id),
        )

    def mark_forwarded(self, campaign_id: int, now: float) -> None:
        self.execute("UPDATE campaigns SET forwarded_at=? WHERE id=?", (now, campaign_id))

    # ------------------------------------------------------------------ steps
    def get_step(self, step_id: int) -> dict | None:
        return self.query_one("SELECT * FROM steps WHERE id=?", (step_id,))

    def due_steps(self, now: float, cleanup_only: bool = False) -> list[dict]:
        sql = "SELECT * FROM steps WHERE status='pending' AND due_at <= ?"
        if cleanup_only:
            sql += " AND is_cleanup=1"
        return self.query(sql + " ORDER BY due_at, id", (now,))

    def busy_target_ids(self) -> set[int]:
        rows = self.query("SELECT DISTINCT target_id FROM steps WHERE status='dispatched'")
        return {r["target_id"] for r in rows}

    def claim_step(self, step_id: int, now: float) -> bool:
        """Atomically move a step pending -> dispatched. False if someone else got it first."""
        return (
            self.execute(
                "UPDATE steps SET status='dispatched', dispatched_at=?, attempts=attempts+1 "
                "WHERE id=? AND status='pending'",
                (now, step_id),
            )
            == 1
        )

    def record_result(self, step_id: int, **fields: Any) -> None:
        allowed = {
            "status",
            "exit_code",
            "output",
            "error",
            "started_at",
            "finished_at",
            "source_ip",
            "target_ip",
            "account",
            "channel",
        }
        bad = set(fields) - allowed
        if bad:
            raise KeyError(f"cannot set {sorted(bad)}")
        cols = ", ".join(f"{k}=?" for k in fields)
        self.execute(f"UPDATE steps SET {cols} WHERE id=?", (*fields.values(), step_id))

    def reschedule(self, step_id: int, due_at: float, error: str) -> None:
        """Put a step back to pending (used to retry cleanup while a host is offline)."""
        self.execute(
            "UPDATE steps SET status='pending', due_at=?, error=? WHERE id=?",
            (due_at, error, step_id),
        )

    def abort_pending_attacks(self, now: float) -> int:
        """Kill switch: cancel every pending attack/noise step. Cleanup is left alone."""
        return self.execute(
            "UPDATE steps SET status='aborted', finished_at=?, error='kill switch' "
            "WHERE status='pending' AND is_cleanup=0",
            (now,),
        )

    def expedite_cleanup(self, now: float) -> int:
        """Kill switch: make every pending cleanup step due right now."""
        return self.execute(
            "UPDATE steps SET due_at=? WHERE status='pending' AND is_cleanup=1", (now,)
        )

    def step_by_token(self, token: str) -> dict | None:
        return self.query_one(
            "SELECT * FROM steps WHERE token=? AND is_cleanup=0 ORDER BY id DESC LIMIT 1",
            (token,),
        )

    # ------------------------------------------------------------------ sink
    def record_hit(
        self,
        *,
        kind: str,
        token: str | None,
        remote_addr: str | None,
        user_agent: str | None,
        size: int,
        now: float,
    ) -> int:
        step = self.step_by_token(token) if token else None
        return self.execute(
            "INSERT INTO sink_hits(ts, kind, token, campaign_id, step_id, remote_addr, "
            "user_agent, bytes) VALUES (?,?,?,?,?,?,?,?)",
            (
                now,
                kind,
                token,
                step["campaign_id"] if step else None,
                step["id"] if step else None,
                remote_addr,
                (user_agent or "")[:300],
                size,
            ),
        )

    def campaign_hits(self, campaign_id: int) -> list[dict]:
        return self.query("SELECT * FROM sink_hits WHERE campaign_id=? ORDER BY ts", (campaign_id,))
