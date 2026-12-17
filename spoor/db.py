"""SQLite storage: settings, targets, campaigns, steps and sink hits.

Plain ``sqlite3`` on purpose: the schema is small and the SQL is easy to read. One connection
is shared between the web app and the scheduler thread, guarded by a lock. Timestamps are
UNIX epoch floats (UTC); the UI formats them.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import Credentials, Vault
from .library import CHANNELS, PHASES
from .modes import AGENT, AGENTLESS, RUN_AS_CHOICES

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
    preflight_at     REAL,
    -- agent | agentless. The column default only applies to rows migrated from before modes
    -- existed (they were set up for remoting); the app always inserts an explicit mode.
    mode             TEXT NOT NULL DEFAULT 'agentless',
    -- Can the target reach Spoor's sink? 1 yes, 0 no (the generator swaps sink techniques for
    -- offline variants), NULL not checked yet (treated as yes). Set by preflight.
    sink_reachable   INTEGER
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
    settings_json TEXT NOT NULL,
    mode          TEXT NOT NULL DEFAULT 'agentless',    -- the target's mode when generated
    notes_json    TEXT,                                 -- generator notes (e.g. sink fallback)
    -- A manual campaign started while paused gets the pause it was started under
    -- (settings.pause_seq); its steps run until the next pause. NULL otherwise.
    paused_run    INTEGER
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
    note          TEXT,                                 -- e.g. why the generator swapped it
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

-- Agents enrolled on agent-mode targets. One active agent per target; re-enrolling replaces it.
CREATE TABLE IF NOT EXISTS agents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id       INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    agent_uid       TEXT NOT NULL UNIQUE,               -- opaque id sent in X-Spoor-Agent
    secret_enc      TEXT NOT NULL,                      -- Fernet-encrypted HMAC secret (rule 7)
    run_as          TEXT NOT NULL,                      -- spoor-agent | SYSTEM
    -- active | uninstalling | removed | replaced (by a newer enrollment)
    status          TEXT NOT NULL DEFAULT 'active',
    hostname        TEXT,
    ip              TEXT,                               -- what the agent reported
    source_ip       TEXT,                               -- what the TCP connection came from
    source_verified INTEGER NOT NULL DEFAULT 1,         -- 0: enrolled through Docker NAT
    os              TEXT,
    elevated        INTEGER,
    posture_json    TEXT,
    enrolled_at     REAL NOT NULL,
    last_seen       REAL,
    checkin_at      REAL,                               -- last posture report
    latency_ms      INTEGER,                            -- round trip the agent measured
    skew_s          REAL,                               -- Spoor clock minus the agent's
    ip_problem      TEXT                                -- why tasks are held (IP changed)
);
CREATE INDEX IF NOT EXISTS agents_target ON agents(target_id, status);

-- One-time install/enroll tokens. Only a SHA-256 of the token is stored, so a copy of the
-- database can't be used to enroll. Single use, expires after an hour, scoped to one target.
CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token_hash TEXT PRIMARY KEY,
    target_id  INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    run_as     TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used_at    REAL,
    refused_reason TEXT                                 -- set when enrollment was refused
);

CREATE TABLE IF NOT EXISTS sink_hits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    kind        TEXT NOT NULL,                  -- beacon | stage | up | benign | preflight
    token       TEXT,
    campaign_id INTEGER,
    step_id     INTEGER,
    remote_addr TEXT,
    user_agent  TEXT,
    bytes       INTEGER NOT NULL DEFAULT 0
);
"""

# Columns added after v0.1. ``Database`` adds any that an older database is missing, so
# existing installs keep working (their targets become agentless, which is how they were set up).
SCHEMA_VERSION = 1
ADDED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("targets", "mode", "TEXT NOT NULL DEFAULT 'agentless'"),
    ("campaigns", "mode", "TEXT NOT NULL DEFAULT 'agentless'"),
    ("targets", "sink_reachable", "INTEGER"),
    ("campaigns", "notes_json", "TEXT"),
    ("steps", "note", "TEXT"),
    ("agents", "checkin_at", "REAL"),
    ("agents", "latency_ms", "INTEGER"),
    ("agents", "skew_s", "REAL"),
    ("agents", "ip_problem", "TEXT"),
    ("campaigns", "paused_run", "INTEGER"),
)

ENROLL_TOKEN_TTL_S = 3600

# Fresh installs start PAUSED with system changes OFF (safety rule 5).
DEFAULT_SETTINGS: dict[str, Any] = {
    "paused": True,
    # Counts the switches into "paused". While paused, attack steps run only for manual
    # campaigns started under the current pause ("Run campaign now works while paused");
    # a campaign that was running when Pause was pressed is held. Cleanup always runs.
    "pause_seq": 0,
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
    # Agent mode. Agents poll every agent_poll_min..max seconds (jittered), are flagged stale
    # after agent_stale_polls missed polls, and uninstall themselves after agent_expiry_days
    # without reaching Spoor.
    "agent_poll_min": 10,
    "agent_poll_max": 20,
    "agent_stale_polls": 3,
    "agent_expiry_days": 7,
}

PENDING = "pending"
DISPATCHED = "dispatched"
# "refused": an agent declined a command that didn't match its technique template (rule 1).
FINAL_STATUSES = (
    "done", "failed", "blocked", "unreachable", "skipped", "lost", "aborted", "refused",
)  # fmt: skip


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
    mode: str = AGENTLESS
    sink_reachable: int | None = None

    @property
    def is_agent(self) -> bool:
        return self.mode == AGENT

    @property
    def account(self) -> str:
        return f"{self.domain}\\{self.username}" if self.domain else f".\\{self.username}"

    @property
    def preflight(self) -> list[dict]:
        """The preflight rows (v1 stored a bare list; v2 stores a report with a "checks" key)."""
        data = json.loads(self.preflight_json) if self.preflight_json else []
        return data.get("checks", []) if isinstance(data, dict) else data

    @property
    def preflight_report(self) -> dict | None:
        """The full preflight v2 report (verdict, hop diagram, fixes), or None before v2."""
        data = json.loads(self.preflight_json) if self.preflight_json else None
        return data if isinstance(data, dict) else None


@dataclass
class Agent:
    id: int
    target_id: int
    agent_uid: str
    secret_enc: str = field(repr=False)
    run_as: str = ""
    status: str = "active"
    hostname: str | None = None
    ip: str | None = None
    source_ip: str | None = None
    source_verified: int = 1
    os: str | None = None
    elevated: int | None = None
    posture_json: str | None = None
    enrolled_at: float = 0.0
    last_seen: float | None = None
    checkin_at: float | None = None
    latency_ms: int | None = None
    skew_s: float | None = None
    ip_problem: str | None = None

    @property
    def posture(self) -> dict:
        return json.loads(self.posture_json) if self.posture_json else {}

    def is_stale(self, now: float, poll_max: float, stale_polls: int) -> bool:
        """Stale after ``stale_polls`` polls at the slowest interval went missing."""
        seen = self.last_seen or self.enrolled_at
        return now - seen > poll_max * stale_polls


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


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
            self._migrate()

    def _migrate(self) -> None:
        """Bring a database created by an older Spoor up to date (additive changes only)."""
        for table, column, ddl in ADDED_COLUMNS:
            have = {r["name"] for r in self._conn.execute(f"PRAGMA table_info({table})")}
            if column not in have:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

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
            if values.get("paused") is True:
                current = self.get_settings()
                if not current["paused"]:  # a new pause: holds whatever is running now
                    values["pause_seq"] = int(current["pause_seq"]) + 1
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
        """An agentless target: Spoor connects in over WinRM/WMI with these credentials."""
        return self.execute(
            "INSERT INTO targets(name, host, username, domain, password_enc, created_at, mode) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, host, username, domain, self.vault.encrypt(password), now, AGENTLESS),
        )

    def add_agent_target(self, *, name: str, host: str, now: float) -> int:
        """An agent-mode target. No credentials: the agent enrolls itself with a token."""
        return self.execute(
            "INSERT INTO targets(name, host, username, domain, password_enc, created_at, mode) "
            "VALUES (?, ?, '', '', ?, ?, ?)",
            (name, host, self.vault.encrypt(""), now, AGENT),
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

    def set_preflight(
        self, target_id: int, status: str, results: list[dict] | dict, now: float
    ) -> None:
        """Store a preflight result: a list of rows, or a v2 report (``Report.to_dict()``)."""
        self.execute(
            "UPDATE targets SET preflight_status=?, preflight_json=?, preflight_at=? WHERE id=?",
            (status, json.dumps(results), now, target_id),
        )

    def set_sink_reachable(self, target_id: int, reachable: bool | None) -> None:
        value = None if reachable is None else int(bool(reachable))
        self.execute("UPDATE targets SET sink_reachable=? WHERE id=?", (value, target_id))

    # ------------------------------------------------------------------ campaigns
    def create_campaign(
        self,
        plan,
        target: Target,
        settings: dict,
        trigger: str,
        now: float,
        paused_run: int | None = None,
    ) -> int:
        """Store a generated Plan; each step's due time is now + its offset."""
        with self._lock:
            cid = self.execute(
                "INSERT INTO campaigns(seed, profile, target_id, target_name, target_host, "
                "trigger, status, created_at, settings_json, mode, notes_json, paused_run) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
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
                    target.mode,
                    json.dumps(list(getattr(plan, "notes", []))),
                    paused_run,
                ),
            )
            for s in plan.steps:
                self.execute(
                    "INSERT INTO steps(campaign_id, idx, technique_id, attack_id, name, tactic, "
                    "shell, command, channel, is_noise, is_cleanup, offset_s, due_at, token, grp, "
                    "ok_exit_codes, source, target_id, note) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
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
                        getattr(s, "note", "") or None,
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

    def due_steps(
        self, now: float, cleanup_only: bool = False, pause_seq: int | None = None
    ) -> list[dict]:
        """Pending steps that are due. ``cleanup_only`` (paused, uninstalling) keeps cleanup
        only, plus, with ``pause_seq``, the steps of manual campaigns started under that pause."""
        sql = "SELECT * FROM steps WHERE status='pending' AND due_at <= ?"
        params: list = [now]
        if cleanup_only and pause_seq is not None:
            sql += (
                " AND (is_cleanup=1 OR campaign_id IN "
                "(SELECT id FROM campaigns WHERE paused_run=?))"
            )
            params.append(pause_seq)
        elif cleanup_only:
            sql += " AND is_cleanup=1"
        return self.query(sql + " ORDER BY due_at, id", tuple(params))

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

    def abort_pending_attacks(
        self, now: float, target_id: int | None = None, reason: str = "kill switch"
    ) -> int:
        """Kill switch (or one agent's uninstall): cancel pending attack/noise steps.

        Cleanup is left alone. ``target_id`` limits it to one target.
        """
        where, args = "status='pending' AND is_cleanup=0", [now, reason]
        if target_id is not None:
            where += " AND target_id=?"
            args.append(target_id)
        return self.execute(
            f"UPDATE steps SET status='aborted', finished_at=?, error=? WHERE {where}", args
        )

    def expedite_cleanup(self, now: float, target_id: int | None = None) -> int:
        """Make pending cleanup steps due right now (all targets, or one)."""
        where, args = "status='pending' AND is_cleanup=1", [now]
        if target_id is not None:
            where += " AND target_id=?"
            args.append(target_id)
        return self.execute(f"UPDATE steps SET due_at=? WHERE {where}", args)

    def open_cleanup_count(self, target_id: int) -> int:
        """Cleanup steps for a target that haven't finished (pending or dispatched)."""
        return self.query_one(
            "SELECT COUNT(*) AS n FROM steps WHERE target_id=? AND is_cleanup=1 "
            "AND status IN ('pending','dispatched')",
            (target_id,),
        )["n"]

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

    def preflight_hit(self, token: str) -> bool:
        """Did the sink see the reverse-path request carrying this preflight token?"""
        row = self.query_one(
            "SELECT 1 AS x FROM sink_hits WHERE kind='preflight' AND token=? LIMIT 1", (token,)
        )
        return row is not None

    def campaign_hits(self, campaign_id: int) -> list[dict]:
        return self.query("SELECT * FROM sink_hits WHERE campaign_id=? ORDER BY ts", (campaign_id,))

    # ------------------------------------------------------------------ agent enrollment
    def create_enrollment_token(
        self, target_id: int, run_as: str, now: float, ttl: float = ENROLL_TOKEN_TTL_S
    ) -> str:
        """A fresh single-use token for one target. Any unused older token for it is revoked."""
        if run_as not in RUN_AS_CHOICES:
            raise ValueError(f"run_as must be one of {RUN_AS_CHOICES}")
        token = secrets.token_urlsafe(24)
        with self._lock:
            self.execute(
                "DELETE FROM enrollment_tokens WHERE target_id=? AND used_at IS NULL", (target_id,)
            )
            self.execute(
                "INSERT INTO enrollment_tokens(token_hash, target_id, run_as, created_at, "
                "expires_at) VALUES (?,?,?,?,?)",
                (hash_token(token), target_id, run_as, now, now + ttl),
            )
        return token

    def peek_enrollment_token(self, token: str, now: float) -> dict | None:
        """The token's row if it is unused and unexpired (does not use it up)."""
        if not token:
            return None
        return self.query_one(
            "SELECT * FROM enrollment_tokens WHERE token_hash=? AND used_at IS NULL "
            "AND expires_at > ?",
            (hash_token(token), now),
        )

    def consume_enrollment_token(self, token: str, now: float) -> dict | None:
        """Atomically use up a valid token. Returns its row, or None if invalid/used/expired."""
        if not token:
            return None
        with self._lock:
            row = self.peek_enrollment_token(token, now)
            if row is None:
                return None
            changed = self.execute(
                "UPDATE enrollment_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL",
                (now, row["token_hash"]),
            )
            return row if changed == 1 else None

    def refuse_enrollment(self, token: str, reason: str) -> None:
        """Remember why a (now used-up) token's enrollment was refused, for the UI."""
        self.execute(
            "UPDATE enrollment_tokens SET refused_reason=? WHERE token_hash=?",
            (reason[:300], hash_token(token)),
        )

    def last_enrollment(self, target_id: int) -> dict | None:
        """The most recent token row for a target (used or not)."""
        return self.query_one(
            "SELECT * FROM enrollment_tokens WHERE target_id=? ORDER BY created_at DESC LIMIT 1",
            (target_id,),
        )

    def pending_enrollment(self, target_id: int, now: float) -> dict | None:
        """The live (unused, unexpired) token row for a target, if any."""
        return self.query_one(
            "SELECT * FROM enrollment_tokens WHERE target_id=? AND used_at IS NULL "
            "AND expires_at > ? ORDER BY created_at DESC LIMIT 1",
            (target_id, now),
        )

    # ------------------------------------------------------------------ agents
    def create_agent(
        self,
        *,
        target_id: int,
        run_as: str,
        secret: str,
        hostname: str,
        ip: str,
        source_ip: str,
        source_verified: bool,
        os: str,
        elevated: bool,
        now: float,
    ) -> Agent:
        """Record a newly enrolled agent; any earlier agent for the target stops working."""
        uid = secrets.token_hex(16)
        with self._lock:
            self.execute(
                "UPDATE agents SET status='replaced' WHERE target_id=? AND status != 'removed'",
                (target_id,),
            )
            self.execute(
                "INSERT INTO agents(target_id, agent_uid, secret_enc, run_as, status, hostname, "
                "ip, source_ip, source_verified, os, elevated, enrolled_at, last_seen) "
                "VALUES (?,?,?,?,'active',?,?,?,?,?,?,?,?)",
                (
                    target_id,
                    uid,
                    self.vault.encrypt(secret),
                    run_as,
                    hostname,
                    ip,
                    source_ip,
                    int(source_verified),
                    os,
                    int(elevated),
                    now,
                    now,
                ),
            )
        return self.agent_by_uid(uid)  # type: ignore[return-value]

    def agent_by_uid(self, agent_uid: str) -> Agent | None:
        row = self.query_one("SELECT * FROM agents WHERE agent_uid=?", (agent_uid,))
        return Agent(**row) if row else None

    def current_agent(self, target_id: int) -> Agent | None:
        """The target's working agent (active or uninstalling), if any."""
        row = self.query_one(
            "SELECT * FROM agents WHERE target_id=? AND status IN ('active','uninstalling') "
            "ORDER BY id DESC LIMIT 1",
            (target_id,),
        )
        return Agent(**row) if row else None

    def last_agent(self, target_id: int, status: str | None = None) -> Agent | None:
        """The target's most recent agent (optionally with a given status), working or not."""
        sql, args = "SELECT * FROM agents WHERE target_id=?", [target_id]
        if status:
            sql += " AND status=?"
            args.append(status)
        row = self.query_one(sql + " ORDER BY id DESC LIMIT 1", args)
        return Agent(**row) if row else None

    def agent_secret(self, agent: Agent) -> bytes:
        return self.vault.decrypt(agent.secret_enc).reveal().encode()

    def touch_agent(self, agent_id: int, now: float) -> None:
        self.execute("UPDATE agents SET last_seen=? WHERE id=?", (now, agent_id))

    def set_agent_status(self, agent_id: int, status: str) -> None:
        self.execute("UPDATE agents SET status=? WHERE id=?", (status, agent_id))

    def record_checkin(
        self,
        agent_id: int,
        *,
        hostname: str,
        ip: str,
        os: str,
        elevated: bool,
        posture: dict,
        latency_ms: int | None,
        skew_s: float,
        ip_problem: str | None,
        now: float,
    ) -> None:
        self.execute(
            "UPDATE agents SET hostname=?, ip=?, os=?, elevated=?, posture_json=?, latency_ms=?, "
            "skew_s=?, ip_problem=?, checkin_at=?, last_seen=? WHERE id=?",
            (hostname, ip, os, int(elevated), json.dumps(posture), latency_ms, skew_s,
             ip_problem, now, now, agent_id),
        )  # fmt: skip

    def set_agent_posture(self, agent_id: int, posture: dict) -> None:
        self.execute("UPDATE agents SET posture_json=? WHERE id=?", (json.dumps(posture), agent_id))
