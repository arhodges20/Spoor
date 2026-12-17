# Spoor

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/spoor-lockup-transparent.png">
    <img src="assets/brand/spoor-lockup.png" width="480" alt="Spoor: a Gila monster lizard beside the Spoor wordmark">
  </picture>
</p>

> **Spoor** (rhymes with "poor"): the tracks an animal leaves for a hunter to follow.
>
> **Leave tracks. Learn to hunt.**

> [!WARNING]
> **For lab networks you own or are authorized to test. Spoor generates suspicious activity on purpose.**

Spoor is an open-source, self-hosted **adversary simulator for homelabs**. It runs as a single
Docker container that behaves like an attacker box: on a randomized schedule it builds a seeded
kill-chain campaign and runs safe, ATT&CK-mapped techniques **remotely** against your Windows lab
machines over **WinRM** and **WMI**. Your existing telemetry (Sysmon, Elastic Defend, Wazuh,
Splunk UF...) records it. You hunt. Then you reveal the **answer key** and see what you missed.

Spoor never collects logs and installs nothing on targets.

## Features (v0.1)

- **One container**: web UI, scheduler, SQLite, remote execution and an in-lab HTTP sink.
- **Agentless Windows targets** over WinRM (`wsmprovhost.exe` parent) and WMI
  (`WmiPrvSE.exe` parent, wmiexec-style), randomized per step.
- **Seeded campaigns** with personas (commodity loader, hands-on-keyboard, insider data theft),
  difficulty, benign noise, timing jitter, and artifacts that **linger, then get cleaned up**.
  Same seed + same settings = same plan.
- **43 curated techniques** (32 attack + 11 noise), referenced by ID only.
  See [docs/TECHNIQUES.md](docs/TECHNIQUES.md).
- **Hidden answer key**: an ATT&CK-mapped timeline with commands as run, channel, account and
  result. Reveal when ready; export JSON; optional syslog forward.
- **Get started checklist + optional guided setup**, and per-host preflight that tells you
  exactly what's wrong and generates a tailored fix script.
- **Kill switch**: pause everything, abort pending steps, clean up now.

## Safety model

| Rule | How it's enforced |
|---|---|
| No arbitrary commands | UI/API accept technique IDs only; commands come from bundled YAML (`spoor/library.py`) |
| Scope guard | Target must be in your CIDR allowlist **and** private (RFC1918 / link-local / ULA). Public IPs and hostnames resolving to them are refused, at add time **and** before every step (`spoor/scope.py`) |
| Nothing leaves the lab | URLs may only point at Spoor's own sink or `*.invalid`; checked on load and in tests |
| No real harm | No credential dumping, AV tampering, log clearing or destructive commands; a denylist enforces it |
| Safe defaults | Fresh installs start **paused** with system changes **off** |
| Cleanup guaranteed | Every host change has a cleanup; it's retried while a host is offline and runs even while paused |
| Secrets | Target passwords are Fernet-encrypted at rest and never logged or displayed |

## Quickstart

You need a Docker host on the lab network and a Windows VM you own (snapshot it first).

```bash
git clone https://github.com/arhodges20/Spoor.git spoor
```

```bash
cd spoor && cp .env.example .env
```

Edit `.env`: set `SPOOR_ADMIN_PASSWORD` and `SPOOR_ADVERTISE_HOST` (the Docker host's lab IP).

```bash
docker compose up -d --build
```

On the Windows target, in an elevated PowerShell:

```powershell
.\scripts\Enable-SpoorTarget.ps1 -SpoorHost <docker-host-ip> -CreateUser spoor-svc -EnableLogging
```

Browse to `http://<docker-host>:8000` and sign in as `admin` with your
`SPOOR_ADMIN_PASSWORD`. The Dashboard's **Get started** card walks you through scope, a target
and preflight (or open **Guided setup** for a step-by-step wizard). Then press **Run campaign now**.

The full walkthrough, including what to hunt for and how to verify cleanup, is in
**[docs/FIRST_RUN.md](docs/FIRST_RUN.md)**.

## How it works

```
 ┌──────────────── Spoor container ────────────────┐         ┌──── Windows lab host ────┐
 │ Web UI / API ── SQLite ── Scheduler (5 s tick)  │  WinRM  │ wsmprovhost.exe → cmd... │
 │                   │            │                ├────────▶│ WmiPrvSE.exe → cmd...    │
 │ Technique YAML ─▶ Generator    └▶ Executors ────┤  WMI    │                          │
 │                   (seeded)        (scope check) │         │ Sysmon / EDR / agent ───────▶ your SIEM
 │ Sink /sink/* ◀──────────────────────────────────┼─────────┤ beacons, stage, exfil    │
 └─────────────────────────────────────────────────┘         └──────────────────────────┘
```

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Target prerequisites and a logging
checklist are in [docs/TARGET_SETUP.md](docs/TARGET_SETUP.md).

## Development

```bash
python3.12 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
```

```bash
ruff check . && ruff format --check . && pytest -q
```

Tests never touch real hosts; they use `FakeExecutor`. After editing the technique YAML,
regenerate the docs with `python scripts/gen_techniques_md.py`. Project conventions and the
safety rules live in [CLAUDE.md](CLAUDE.md).

## Roadmap

- **v0.2**: beachhead implant (PowerShell scheduled task over WinRM) so local steps don't all look
  remote; pivoting A→B→C; SMB-service and remote-schtask channels.
- **v0.3**: Linux/SSH targets; challenge/scoring mode; Sigma rule validation.
- **Later**: community technique packs, Atomic Red Team import filter, CTI-based personas, OVA.

## License

Apache-2.0. See [LICENSE](LICENSE). Responsible use and vulnerability reporting:
[SECURITY.md](SECURITY.md).
