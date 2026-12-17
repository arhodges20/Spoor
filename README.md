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
kill-chain campaign and runs safe, ATT&CK-mapped techniques against your Windows lab machines,
either through a small **PowerShell agent** you paste onto the target or **agentlessly** over
**WinRM** and **WMI**. Your existing telemetry (Sysmon, Elastic Defend, Wazuh, Splunk UF...)
records it. You hunt. Then you reveal the **answer key** and see what you missed.

Spoor never collects logs. In agentless mode it installs nothing on targets.

## Features (v0.1)

- **One container**: web UI, scheduler, SQLite, remote execution and an in-lab HTTP sink.
- **Two execution modes per target.** **Agent**: plain PowerShell 5.1, installed with one
  elevated command, polling Spoor over signed HTTP on one outbound port. **Agentless**: WinRM
  (`wsmprovhost.exe` parent) and WMI (`WmiPrvSE.exe` parent, wmiexec-style), randomized per step.
  See [Choose a mode](#choose-a-mode).
- **Seeded campaigns** with personas (commodity loader, hands-on-keyboard, insider data theft),
  difficulty, benign noise, timing jitter, and artifacts that **linger, then get cleaned up**.
  Same seed + same settings = same plan.
- **43 curated techniques** (32 attack + 11 noise), referenced by ID only.
  See [docs/TECHNIQUES.md](docs/TECHNIQUES.md).
- **Hidden answer key**: an ATT&CK-mapped timeline with commands as run, channel, account and
  result. Reveal when ready; export JSON; optional syslog forward.
- **Get started checklist + optional guided setup**.
- **Hop-by-hop preflight**: a diagram of the path from Spoor to the target and back that names
  the blocked hop (network, target firewall, account, or the Spoor host's own firewall) and gives
  copy-paste fixes. The same checks run in a terminal with `spoor doctor`.
- **Sink fallback**: if a target can't reach Spoor's sink, sink techniques are swapped for
  `.invalid` variants or skipped (and the answer key says so), so campaigns never stall.
- **Kill switch**: pause everything, abort pending steps, clean up now.

## Safety model

| Rule | How it's enforced |
|---|---|
| No arbitrary commands | UI/API accept technique IDs only; commands come from bundled YAML (`spoor/library.py`). The agent re-checks every command against templates generated from the same YAML and refuses anything else |
| Scope guard | Target must be in your CIDR allowlist **and** private (RFC1918 / link-local / ULA). Public IPs and hostnames resolving to them are refused, at add time, at agent enrollment **and** before every step (`spoor/scope.py`) |
| Nothing leaves the lab | URLs may only point at Spoor's own sink or `*.invalid`; checked on load and in tests |
| No real harm | No credential dumping, AV tampering, log clearing or destructive commands; a denylist enforces it |
| Safe defaults | Fresh installs start **paused** with system changes **off** |
| Cleanup guaranteed | Every host change has a cleanup; it's retried while a host is offline and runs even while paused. Uninstalling an agent runs its pending cleanup first |
| Secrets | Target passwords and agent secrets are Fernet-encrypted at rest and never logged or displayed |

## Choose a mode

Each target has its own mode; you can mix them. New targets default to **agent**.

| | **Agent** (default) | **Agentless** |
|---|---|---|
| Setup | Paste one command in an elevated PowerShell on the target | Run `Enable-SpoorTarget.ps1` once, then give Spoor an admin account |
| Network | One **outbound** port: target → Spoor (TCP 8000). No inbound rules | **Inbound** WinRM 5985 and/or WMI (135, 445 + dynamic RPC) from Spoor |
| Installs | `%ProgramData%\Spoor\agent.ps1`, a scheduled task, and (by default) a `spoor-agent` local admin; all removed by Uninstall | Nothing |
| Telemetry | Techniques run locally under a `powershell.exe` parent, like an implant | Remote execution: `wsmprovhost.exe` / `WmiPrvSE.exe` parents and network logons (4624 type 3) |
| Credentials in Spoor | None (a per-agent signing secret) | The target account's password (encrypted) |
| Answer-key channel | `agent` | `winrm` / `wmi` |

Pick **agent** for the easiest setup or when you can't open inbound ports. Pick **agentless** to
practice hunting lateral movement over WinRM/WMI, or when you don't want anything installed. The
generator, answer key, cleanup, pause and kill switch work the same in both.

## Quickstart

You need a Docker host on the lab network and a Windows VM you own (snapshot it first).

**Start Spoor** (both modes):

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

Browse to `http://<docker-host>:8000`, sign in as `admin` with your `SPOOR_ADMIN_PASSWORD`, and
set your lab **scope** (e.g. `192.168.56.0/24`). The Dashboard's **Get started** card walks you
through the rest (or open **Guided setup** for a step-by-step wizard).

### Agent mode in 3 steps

1. **Targets → Add target**, leave the mode on **Agent**, enter the VM's IP. Spoor shows a
   one-line install command (single use, valid for an hour).
2. Paste it into an **elevated** PowerShell on the VM. The page flips from *Waiting for
   check-in…* to *Agent connected*.
3. Press **Run campaign now** on the Dashboard.

### Agentless mode in 3 steps

1. On the VM, in an elevated PowerShell:
   ```powershell
   .\scripts\Enable-SpoorTarget.ps1 -SpoorHost <docker-host-ip> -CreateUser spoor-svc -EnableLogging
   ```
2. **Targets → Add target**, choose **Agentless**, enter the VM's IP and the `spoor-svc`
   credentials, then **Run preflight** until it shows no ✗.
3. Press **Run campaign now** on the Dashboard.

Fresh installs start **paused**: **Run campaign now** works while paused, but nothing starts on
its own until you press **Start continuous mode**.

The full walkthrough, including what to hunt for and how to verify cleanup, is in
**[docs/FIRST_RUN.md](docs/FIRST_RUN.md)**. If something doesn't connect, the target's preflight
(or `docker compose exec spoor spoor doctor <host>`) shows which hop is blocked; see
[Troubleshooting with preflight](docs/TARGET_SETUP.md#troubleshooting-with-preflight).

## How it works

```
 ┌──────────────── Spoor container ────────────────┐            ┌──── Windows lab host ────┐
 │ Web UI / API ── SQLite ── Scheduler (5 s tick)  │  WinRM     │ wsmprovhost.exe → cmd... │
 │                   │            │                ├───────────▶│ WmiPrvSE.exe → cmd...    │
 │ Technique YAML ─▶ Generator    ├▶ Executors ────┤  WMI       │  (agentless)             │
 │                   (seeded)     │  (scope check) │            │                          │
 │                                └▶ /agent/v1/* ◀─┼────────────┤ agent.ps1 → powershell...│
 │                                   (signed poll) │  HTTP poll │  (agent mode)            │
 │ Sink /sink/* ◀──────────────────────────────────┼────────────┤ beacons, stage, exfil    │
 └─────────────────────────────────────────────────┘            │ Sysmon / EDR ──────────────▶ your SIEM
                                                                └──────────────────────────┘
```

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and the agent-mode design,
[docs/design/agent-mode.md](docs/design/agent-mode.md). Target prerequisites for both modes and a
logging checklist are in [docs/TARGET_SETUP.md](docs/TARGET_SETUP.md).

## Development

```bash
python3.12 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
```

```bash
ruff check . && ruff format --check . && pytest -q
```

Tests never touch real hosts or networks: they use `FakeExecutor`, a `FakeAgent` and fake
sockets. The PowerShell agent has Pester tests (`tests/agent/*.Tests.ps1`, run in CI with `pwsh`).
After editing the technique YAML, run `python scripts/gen_techniques_md.py` and
`python scripts/gen_agent_allowlist.py` (tests check both are current). Project conventions and the
safety rules live in [CLAUDE.md](CLAUDE.md).

## Roadmap

- **v0.2**: beachhead implant (an agent dropped by a technique instead of installed by you, built
  on agent mode); pivoting A→B→C through agents; SMB-service and remote-schtask channels.
- **v0.3**: Linux/SSH targets; challenge/scoring mode; Sigma rule validation.
- **Later**: community technique packs, Atomic Red Team import filter, CTI-based personas, OVA.

## License

Apache-2.0. See [LICENSE](LICENSE). Responsible use and vulnerability reporting:
[SECURITY.md](SECURITY.md).
