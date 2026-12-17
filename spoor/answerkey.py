"""The answer key: what Spoor actually did, as an ATT&CK-mapped timeline.

It stays hidden (only counts are shown) until the user presses **Reveal**, so they hunt first.
After reveal it can be exported as JSON and, optionally, forwarded to a syslog collector.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
from datetime import UTC, datetime

from .agent.launch import agent_command_line
from .db import Database
from .executors.base import encoded_command_line
from .executors.wmi import wmi_command_line
from .modes import AGENT, AGENT_CHANNEL, AGENTLESS
from .scope import is_private, system_resolver

log = logging.getLogger("spoor.answerkey")

SYSLOG_PEN = 32473  # RFC 5612 documentation enterprise number, used for structured data IDs


class NotRevealed(PermissionError):
    pass


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def category(step: dict) -> str:
    if step["is_cleanup"]:
        return "cleanup"
    return "noise" if step["is_noise"] else "attack"


def command_as_run(step: dict) -> str:
    """The command line as the target saw it (as closely as Spoor can know it)."""
    shell, command, channel = step["shell"], step["command"], step["channel"]
    if channel == "agent":  # a child of the agent's powershell.exe on the target
        return agent_command_line(shell, command)
    if channel == "wmi":
        return wmi_command_line(shell, command, "__<timestamp>")
    if shell == "powershell_encoded":
        return encoded_command_line(command)
    return command  # cmd via WinRS, or PowerShell inside the wsmprovhost runspace


def summary(db: Database, campaign_id: int) -> dict:
    """What is safe to show before reveal: counts, no techniques."""
    steps = db.campaign_steps(campaign_id)
    done = [s for s in steps if s["status"] not in ("pending", "dispatched")]
    return {
        "total_steps": len(steps),
        "finished_steps": len(done),
        "pending_steps": len(steps) - len(done),
    }


def timeline(db: Database, campaign_id: int) -> list[dict]:
    campaign = db.get_campaign(campaign_id)
    hits_by_step: dict[int, list[dict]] = {}
    for h in db.campaign_hits(campaign_id):
        hits_by_step.setdefault(h["step_id"], []).append(
            {"time": iso(h["ts"]), "kind": h["kind"], "from": h["remote_addr"], "bytes": h["bytes"]}
        )
    rows = []
    for s in db.campaign_steps(campaign_id):
        target_ip = s["target_ip"] or campaign["target_host"]
        rows.append(
            {
                "idx": s["idx"],
                "time": iso(s["started_at"] or s["due_at"]),
                "planned_time": iso(s["due_at"]),
                "category": category(s),
                "tactic": s["tactic"],
                "attack_id": s["attack_id"],
                "technique_id": s["technique_id"],
                "technique": s["name"],
                # How this step reached the target: the agent channel is agent mode, WinRM and
                # WMI are agentless. Derived from the channel so the two can never disagree.
                "mode": AGENT if s["channel"] == AGENT_CHANNEL else AGENTLESS,
                "channel": s["channel"],
                "source": s["source_ip"] or s["source"],
                "target": f"{campaign['target_name']} ({target_ip})",
                "account": s["account"],
                "command": s["command"],
                "command_as_run": command_as_run(s),
                "status": s["status"],
                "exit_code": s["exit_code"],
                "output": s["output"],
                "error": s["error"],
                "note": s["note"] or "",
                "sink_hits": hits_by_step.get(s["id"], []),
            }
        )
    return rows


def build(db: Database, campaign_id: int, require_revealed: bool = True) -> dict:
    campaign = db.get_campaign(campaign_id)
    if campaign is None:
        raise KeyError(campaign_id)
    if require_revealed and not campaign["revealed_at"]:
        raise NotRevealed("Reveal the answer key first.")
    rows = timeline(db, campaign_id)
    return {
        "spoor_answer_key": 1,
        "campaign": {
            "id": campaign["id"],
            "seed": campaign["seed"],
            "persona": campaign["profile"],
            "trigger": campaign["trigger"],
            "mode": campaign["mode"],  # agent | agentless: how the steps reached the target
            "status": campaign["status"],
            "target": {"name": campaign["target_name"], "host": campaign["target_host"]},
            "created_at": iso(campaign["created_at"]),
            "finished_at": iso(campaign["finished_at"]),
            "revealed_at": iso(campaign["revealed_at"]),
            "settings": json.loads(campaign["settings_json"]),
            "notes": json.loads(campaign["notes_json"] or "[]"),
        },
        "counts": {
            "attack": sum(r["category"] == "attack" for r in rows),
            "noise": sum(r["category"] == "noise" for r in rows),
            "cleanup": sum(r["category"] == "cleanup" for r in rows),
            "blocked": sum(r["status"] == "blocked" for r in rows),
        },
        "timeline": rows,
    }


def reveal(db: Database, campaign_id: int, now: float) -> dict:
    if db.get_campaign(campaign_id) is None:
        raise KeyError(campaign_id)
    db.mark_revealed(campaign_id, now)
    maybe_forward(db, campaign_id, "reveal", now)
    return build(db, campaign_id)


# ---------------------------------------------------------------------- syslog
def syslog_messages(key: dict, hostname: str = "spoor") -> list[str]:
    """One RFC 5424 message per timeline row. Facility local0, severity notice."""
    pri = 16 * 8 + 5
    cid = key["campaign"]["id"]
    out = []
    for row in key["timeline"]:
        sd_params = {
            "campaign": cid,
            "idx": row["idx"],
            "category": row["category"],
            "tactic": row["tactic"],
            "attack": row["attack_id"] or "-",
            "technique": row["technique_id"],
            "channel": row["channel"],
            "status": row["status"],
        }
        sd = " ".join(f'{k}="{_sd_escape(str(v))}"' for k, v in sd_params.items())
        msg = json.dumps({k: row[k] for k in ("technique", "account", "command_as_run")})
        ts = row["time"] or "-"
        out.append(f"<{pri}>1 {ts} {hostname} spoor - answerkey [spoor@{SYSLOG_PEN} {sd}] {msg}")
    return out


def _sd_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def send_syslog(messages: list[str], host: str, port: int, protocol: str) -> None:
    address = system_resolver(host)[0]
    if not is_private(ipaddress.ip_address(address)):
        raise ValueError("syslog destination must be a private (lab) address")
    if protocol == "tcp":
        with socket.create_connection((address, port), timeout=5) as sock:
            for m in messages:
                data = m.encode("utf-8")
                sock.sendall(f"{len(data)} ".encode() + data)  # RFC 6587 octet counting
    else:
        with socket.socket(
            socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM
        ) as sock:
            for m in messages:
                sock.sendto(m.encode("utf-8")[:8192], (address, port))


def maybe_forward(db: Database, campaign_id: int, event: str, now: float, sender=send_syslog):
    """Forward the key to syslog if enabled for this event and not already sent."""
    s = db.get_settings()
    campaign = db.get_campaign(campaign_id)
    if not s["syslog_enabled"] or not s["syslog_host"] or campaign["forwarded_at"]:
        return False
    if s["syslog_when"] != event:
        return False
    try:
        key = build(db, campaign_id, require_revealed=False)
        sender(syslog_messages(key), s["syslog_host"], int(s["syslog_port"]), s["syslog_protocol"])
        db.mark_forwarded(campaign_id, now)
        return True
    except Exception as exc:
        log.warning("syslog forward for campaign %s failed: %s", campaign_id, exc)
        return False
