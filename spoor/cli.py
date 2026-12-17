"""Command line: ``spoor doctor <host> [--user U]``.

Runs the same preflight v2 engine as the web UI and prints the hop diagram, the verdict, every
check and the fix snippets in the terminal. Meant to be run inside the container, where Spoor's
config, database and network position are:

    docker compose exec spoor spoor doctor 192.168.56.10
    docker compose exec spoor spoor doctor win11-1 --user LAB\\spoor-svc

Without ``--user`` it runs the network test only (name resolution, scope, TCP 5985/445/135).
With it, the password is asked for interactively and never accepted as an argument, so it
can't end up in shell history or a process list. The scope guard applies exactly as in the UI:
the host must be inside the allowlist set in Settings.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time
from collections.abc import Callable
from typing import TextIO

from .config import ConfigError, load_config
from .crypto import Credentials, Secret, Vault, load_or_create_key
from .db import Database
from .hops import FAIL, ICONS, PASS, UNKNOWN, WARN, Report, SpoorSide
from .library import CHANNELS
from .preflight import run_preflight

WHERE = {
    "network": "the network",
    "target": "on the target",
    "spoor": "on the Spoor host",
    "account": "the target account",
    "dns": "name resolution",
    "scope": "scope",
}
COLORS = {PASS: "32", WARN: "33", FAIL: "31", "info": "36", "skip": "90", UNKNOWN: "90"}


# ---------------------------------------------------------------------- rendering
class Painter:
    """ANSI colours when writing to a terminal (and NO_COLOR isn't set), plain text otherwise."""

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, status: str) -> str:
        code = COLORS.get(status)
        return f"\033[{code}m{text}\033[0m" if self.enabled and code else text

    def bold(self, text: str) -> str:
        return f"\033[1m{text}\033[0m" if self.enabled else text


def render_text(report: Report, host: str, paint: Painter) -> str:
    """The whole report as terminal text."""
    out: list[str] = []
    title = f"Spoor doctor: {host}"
    if report.network_only:
        title += " (network test only)"
    out += [paint.bold(title), ""]

    if report.paths:
        width = max(len(p.label) for p in report.paths)
        for p in report.paths:
            line = p.nodes[0]
            for link, node in zip(p.links, p.nodes[1:], strict=True):
                mark = ICONS[link.status] + (f" {link.text}" if link.text else "")
                line += f" ──{paint(mark, link.status)}──▶ {node}"
            out.append(f"  {p.label.ljust(width)}  {line}")
        out.append("")

    v = report.verdict
    where = f" ({WHERE[v.where]})" if v.where in WHERE else ""
    label = {PASS: "Ready", WARN: "Warning", FAIL: "Blocked"}.get(v.status, "Result")
    out.append(paint(f"{label}{where}: ", v.status) + v.text)
    out += [f"  Also: {a}" for a in report.also]
    out.append("")

    out.append(paint.bold("Checks"))
    name_w = max((len(c.name) for c in report.checks), default=0)
    for c in report.checks:
        out.append(f"  {paint(c.icon, c.status)} {c.name.ljust(name_w)}  {c.detail}")
        if c.fix and c.status in (WARN, FAIL):
            out.append(f"    {' ' * name_w}  fix: {c.fix}")
    out.append("")

    if report.fixes:
        out.append(paint.bold("How to fix it"))
        for f in report.fixes:
            out.append(f"  == {f.title} ==")
            if f.intro:
                out.append(f"  {f.intro}")
            for sn in f.snippets:
                out.append(f"  -- {sn.label} --")
                out += [f"    {line}" for line in sn.code.splitlines()]
            if f.table:
                out += [f"    {line}" for line in _table(f.table)]
            if f.note:
                out.append(f"  {f.note}")
            out.append("")

    out.append(paint.bold("Spoor side"))
    for c in report.spoor:
        out.append(f"  {paint(c.icon, c.status)} {c.name}: {c.detail}")
        if c.fix and c.status in (WARN, FAIL):
            out.append(f"      fix: {c.fix}")
    return "\n".join(out) + "\n"


def _table(rows: list[dict]) -> list[str]:
    cols = [("direction", "Direction"), ("source", "Source"), ("destination", "Destination"),
            ("protocol", "Proto"), ("ports", "Port(s)"), ("purpose", "For")]  # fmt: skip
    widths = {k: max(len(title), *(len(str(r.get(k, ""))) for r in rows)) for k, title in cols}
    lines = ["  ".join(title.ljust(widths[k]) for k, title in cols).rstrip()]
    for r in rows:
        lines.append("  ".join(str(r.get(k, "")).ljust(widths[k]) for k, _ in cols).rstrip())
    return lines


# ---------------------------------------------------------------------- doctor
def parse_user(text: str) -> tuple[str, str]:
    """Split an account name: DOMAIN\\user and user@domain carry a domain; user and .\\user
    are local accounts."""
    if "\\" in text:
        domain, user = text.split("\\", 1)
        return user, "" if domain == "." else domain
    if "@" in text:
        user, domain = text.split("@", 1)
        return user, domain
    return text, ""


def doctor(
    args: argparse.Namespace,
    *,
    db: Database,
    spoor: SpoorSide,
    executors: dict,
    out: TextIO,
    ask_password: Callable[[str], str],
    color: bool,
    **overrides,
) -> int:
    """Run preflight v2 against ``args.host``; returns the exit code (1 when blocked)."""
    settings = db.get_settings()
    creds = None
    if args.user:
        user, domain = parse_user(args.user)
        password = ask_password(f"Password for {args.user} on {args.host}: ")
        creds = Credentials(user, Secret(password), domain)
    channels = [c.strip() for c in args.channels.split(",")] if args.channels else None
    channels = channels or settings["channels"]
    unknown = [c for c in channels if c not in CHANNELS]
    if unknown:
        out.write(f"spoor doctor: unknown channel(s): {', '.join(unknown)} (use winrm, wmi)\n")
        return 2
    report = run_preflight(
        host=args.host,
        creds=creds,
        scope_cidrs=settings["scope_cidrs"],
        channels=channels,
        executors=executors,
        now=time.time(),
        spoor=spoor,
        targets_exist=True,
        sink_hit=db.preflight_hit,
        **overrides,
    )
    if args.json:
        out.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        out.write(render_text(report, args.host, Painter(color)))
    return 1 if report.status == FAIL else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="spoor", description="Spoor command line tools.")
    sub = parser.add_subparsers(dest="command", required=True)
    d = sub.add_parser(
        "doctor",
        help="diagnose the path to a Windows host, hop by hop",
        description="Run preflight v2 against a host and print the hop diagram, the verdict and "
        "fix snippets. Without --user, only the network is tested (no login).",
    )
    d.add_argument("host", help="the target's IP address or host name (must be in scope)")
    d.add_argument(
        "--user",
        help="account for the login checks, e.g. LAB\\spoor-svc or spoor-svc; "
        "the password is asked for, never passed as an argument",
    )
    d.add_argument("--channels", help="comma-separated: winrm,wmi (default: from Settings)")
    d.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = load_config()
    except ConfigError as exc:
        print(f"spoor: {exc}", file=sys.stderr)
        return 2
    from .executors import default_executors
    from .netinfo import container_addresses, docker_desktop_addresses

    db = Database(config.db_path, Vault(load_or_create_key(config.data_dir, config.secret_key)))
    spoor = SpoorSide(
        config.advertise_host, config.port, container_addresses(), docker_desktop_addresses()
    )
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    return doctor(
        args,
        db=db,
        spoor=spoor,
        executors=default_executors(),
        out=sys.stdout,
        ask_password=getpass.getpass,
        color=color,
    )


if __name__ == "__main__":
    sys.exit(main())
