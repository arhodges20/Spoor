# CLAUDE.md — Spoor project conventions

Spoor is a self-hosted adversary simulator. It runs safe, ATT&CK-mapped techniques remotely
(WinRM / WMI) against Windows lab hosts so defenders can practice threat hunting. This file is
the contract for anyone (human or AI) changing the code.

## Safety rules (non-negotiable; each one is covered by tests)

1. **No arbitrary commands.** The UI/API only ever accept technique **IDs**. Command text comes
   from `spoor/techniques/*.yaml` plus generator placeholders (`@@name@@`, `@@hex@@`, `@@sink@@`).
2. **Scope guard.** A target must be inside the user's CIDR allowlist **and** inside RFC1918 /
   link-local / ULA (or loopback for dev). Public IPs are refused even when allowlisted; hostnames
   that resolve to public IPs are refused. Checked when a target is added **and** before every
   execution (`spoor/scope.py`).
3. **Nothing leaves the lab.** URLs in commands must be `@@sink@@` or a `*.invalid` domain.
   `spoor/library.py` validates this on load.
4. **No real harm.** No credential dumping (LSASS, SAM/SECURITY hives), no AV tampering
   (query only), no log clearing, nothing destructive, no internet downloads. The library
   denylist regex enforces the obvious cases — do not weaken it.
5. **Safe defaults.** Fresh installs start **paused** with `allow_system_changes=false`.
6. **Cleanup guaranteed.** Every `modifies_system: true` technique has a `cleanup`. Cleanup runs
   even while paused, is retried while a host is offline, and the kill switch runs it immediately.
7. **Secrets.** Target credentials are Fernet-encrypted at rest. Never log them, never render them.
8. **Banner.** README and UI footer say: *"For lab networks you own or are authorized to test.
   Spoor generates suspicious activity on purpose."*

## Conventions

- Python 3.12, FastAPI + Jinja2 + HTMX, plain `sqlite3` (see `spoor/db.py`).
- `generator.generate()` is pure: only `random.Random(seed)`, no globals, no clock.
- Executors never raise into the scheduler; they return a `Result` with a status.
- Tests never touch real hosts: use `FakeExecutor` (`spoor/executors/base.py`).
- Run `ruff check . && ruff format --check . && pytest` before committing.
- After editing technique YAML, run `python scripts/gen_techniques_md.py` and
  `python scripts/gen_agent_allowlist.py` (tests check both). The second regenerates the agent's
  embedded allowlist and the shared Python/Pester test vectors.
- Never commit `.env`, `data/`, or a `SPOOR_SECRET_KEY`.
- Prefer clarity over cleverness — this codebase is read by people learning security engineering.
- Roadmap features (beachhead implant, pivoting, Linux targets, scoring) are **out of scope**
  for v0.1. Leave `# v0.2:` markers where hooks will go; don't build them.
