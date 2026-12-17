# Design: agent execution mode + preflight v2

Status: proposed · Branch: `feat/agent-mode-and-preflight-v2`

Spoor v0.1 runs every technique **agentless**: the container reaches into a Windows lab host
over WinRM or WMI and runs a command. That needs inbound firewall rules on each target and
produces "real" remote-execution telemetry (`wsmprovhost.exe` / `WmiPrvSE.exe` parents, network
logons).

This adds a second mode, **agent**: a small PowerShell implant on the target polls Spoor and runs
the same library techniques locally. It is the easiest setup (one outbound port, no inbound
rules) and produces local-execution telemetry (a `powershell.exe` parent). It is also the
foundation the v0.2 roadmap builds on (beachhead implant, pivoting) — see
[v0.2 markers](#v02-markers).

**Every CLAUDE.md safety rule applies to both modes, unchanged.** The hard part of agent mode is
keeping safety rule 1 ("the UI/API only ever accept technique **IDs**; command text comes from
the YAML plus generator placeholders") true when the command is executed by code running on the
target, outside the server's control. Section
[Template verification](#3-template-verification-safety-rule-1-end-to-end) is how we do that, and
it is the single most important part of this design.

---

## 1. Execution modes

A target gains a `mode` column: `agentless` (today's behaviour) or `agent`.

- **New targets default to `agent`** (easiest setup).
- **Existing targets migrate to `agentless`** — their inbound WinRM/WMI setup already exists and
  their recorded telemetry expectations shouldn't silently change.

Both modes share everything else. The generator, answer key, cleanup, kill switch, pause, scope
guard and difficulty are identical; only the **transport** differs — how a filled command reaches
the target and how its result comes back.

| | Agentless (v0.1) | Agent (new) |
|---|---|---|
| Software on target | none | `agent.ps1` (plain PowerShell) |
| Firewall | inbound WinRM 5985 / WMI 135+445 on the target | one **outbound** port: target → Spoor `SPOOR_PORT` |
| Transport | server pushes over WinRM/WMI | agent pulls over signed HTTP |
| Telemetry parent | `wsmprovhost.exe` / `WmiPrvSE.exe`, network logon (type 3) | `powershell.exe` (scheduled task), local |
| Setup effort | enable remoting + rules + creds | paste one elevated one-liner |
| Answer-key channel | `winrm` / `wmi` | `agent` |

The answer key already records a `channel` and `source` per step. We record **`mode`** on the
campaign and keep `channel` per step; `agent` becomes a new channel value. A hunter reading the key
sees exactly which transport produced each artifact.

---

## 2. Agent mode

### 2.1 Install (one-liner from the UI)

"Add target → Agent" creates the target record (status `enrolling`) and shows a copy-paste
**elevated** PowerShell one-liner:

```powershell
# shown in the UI, with the real host/token filled in
$t='<enrollment-token>'; iwr "http://<SPOOR_ADVERTISE_HOST>:<PORT>/agent/install.ps1?t=$t" `
  -UseBasicParsing | iex
```

- The **enrollment token** is single-use, expires in 1 hour, and is scoped to that one target
  record. It only authorises `GET /agent/install.ps1` and one `POST /agent/v1/enroll`.
- The page polls (HTMX) and shows **"Waiting for check-in…"** until the agent enrolls, then flips
  to the agent card (last check-in, elevation, posture).

`install.ps1`:

1. Copies the agent to `%ProgramData%\Spoor\agent.ps1` and writes `%ProgramData%\Spoor\agent.json`
   (Spoor URL, agent id — **never the secret in cleartext**; see 2.3).
2. **Run-as choice** (default **dedicated local admin `spoor-agent`**, alternative `SYSTEM`):
   a dedicated profile means `HKCU` techniques land in a real user hive, which is better
   telemetry than `SYSTEM`'s. The account is local, added to the local Administrators group, with
   a random password Spoor never stores in cleartext (the agent re-derives nothing from it; it's
   only there so the scheduled task can log on).
3. Registers a scheduled task **`Spoor Agent`** that runs the agent at startup and restarts on
   failure (`-RestartCount 999 -RestartInterval PT1M`).
4. Enrolls (see 2.2) and starts the first poll loop.

Plain PowerShell only — **no compiled binary** (Defender quarantines unknown EXEs, and a binary
would hide what runs). Windows PowerShell **5.1** compatible (no `pwsh`-only syntax, no `ConvertFrom-Json -AsHashtable`).

### 2.2 Protocol (pull-based HTTP on `SPOOR_PORT`)

All agent endpoints live under `/agent/v1/` and carry a JSON body. **Enrollment** uses the
one-time token; every request **after** enrollment is signed with the per-agent secret.

```
install  GET  /agent/install.ps1?t=<enroll-token>     -> agent.ps1 (token-gated, single file)
enroll   POST /agent/v1/enroll      {token, hostname, ip, os, elevated}  -> {agent_id, secret, poll}
poll     POST /agent/v1/poll        {}                 -> {tasks:[{step_id, technique_id, shell, command}], control}
result   POST /agent/v1/result      {step_id, status, exit_code, output} -> {ack:true}
checkin  POST /agent/v1/checkin     {posture...}       -> {ok, config}
```

- **Enroll** returns a freshly generated **per-agent secret** (32 random bytes, base64). The
  server stores it Fernet-encrypted (safety rule 7); the agent stores it DPAPI-protected
  (`ConvertFrom-SecureString`, machine scope) in `agent.json`. The enrollment token is burned.
- **Poll** every **10–20 s, jittered**. The response lists the steps this agent should run now
  (only steps whose `due_at` has passed, in order, respecting pause/kill — the scheduler decides,
  not the agent). Empty list = nothing to do.
- **Result** posts the outcome of one step. Idempotent on `step_id` (a retried result after a
  dropped response is accepted, not double-counted).

#### Signing

Every signed request and **every server response** to the agent carries:

```
X-Spoor-Agent: <agent_id>
X-Spoor-Timestamp: <unix seconds>
X-Spoor-Nonce: <16 random bytes, hex>
X-Spoor-Sig: hex(HMAC_SHA256(secret, timestamp || "\n" || nonce || "\n" || method || "\n" || path || "\n" || body))
```

- **Skew**: reject if `|now − timestamp| > 300 s` (5 min), both directions.
- **Replay**: reject a `(agent_id, nonce)` already seen inside the skew window. The server keeps an
  in-memory nonce cache (TTL = skew window); a restart forgets it, which at worst re-allows a
  replay that is itself inside 5 minutes — acceptable for a single-container lab tool, and the
  result endpoint is idempotent anyway.
- **Server → agent**: responses are signed the same way (the agent is the verifier). The agent
  **rejects unsigned or badly-signed responses** and does not act on them — this is what stops a
  man-in-the-middle (or a stray proxy) from injecting tasks. Timestamp/nonce on responses use the
  same rules.
- Comparison is constant-time (`hmac.compare_digest`).

#### Safety rule 1, end to end

The server only ever sends `{step_id, technique_id, shell, command}` where `command` is the YAML
template with generator placeholders filled — exactly what the agentless path would run. But we do
**not** trust the transport. The agent carries an **embedded allowlist** (technique id → shell →
command template) generated from the YAML at build time, and before running anything it
re-verifies that the received `command` is a legal fill of that technique's template. See
section 3. Anything that doesn't match is **refused and reported** (`status=refused`), never run.

#### Scope guard on enrollment

Enrollment is refused unless **both** the agent's self-reported `ip` **and** the TCP source IP of
the connection are private (RFC1918 / link-local / ULA) **and** inside the target's scope
allowlist. A public source IP, or a mismatch that smells like NAT from outside the lab, is
refused with a clear reason. (Reusing `spoor/scope.py`.)

### 2.3 Lifecycle

- **Pause**: the scheduler stops handing out new *attack* steps; **cleanup steps still poll out and
  run** (safety rule 6). The agent itself has no say — it just polls and runs what it's given.
- **Kill switch**: aborts pending steps and runs pending cleanups immediately, same as agentless.
  The next poll returns the cleanup steps (and a `control: "killed"` hint so the agent can quiet
  its loop).
- **Uninstall** (UI button or `scripts/Uninstall-SpoorAgent.ps1`): queues any pending cleanups
  **first**, then an `uninstall` control step. The agent removes the scheduled task, the
  `%ProgramData%\Spoor` tree and the `spoor-agent` account, then exits. The server marks the agent
  `removed`.
- **Self-expiry**: if the agent can't reach Spoor for **7 days** (configurable
  `agent_expiry_days`), it uninstalls itself. This guarantees no orphaned implant outlives a lab.
- **Logging**: a small **rotating** log at `%ProgramData%\Spoor\logs\agent-*.log` (5 × 256 KB).
  **Never** logs the secret, the DPAPI blob, or command output beyond a short, truncated echo.

---

## 3. Template verification (safety rule 1 end-to-end)

This is the security core. It lives in `spoor/agent/templates.py` (Python, for the server-side
test and the generator) and is mirrored in the agent's PowerShell (`Test-SpoorCommand`).

**Build-time allowlist.** `scripts/gen_agent_allowlist.py` reads `spoor/techniques/*.yaml` and
emits a data file (`spoor/agent/allowlist.json` and an embedded copy in `agent.ps1`) of:

```json
{ "<technique-id>": { "shell": "powershell|cmd", "template": "<raw command with @@...@@>" } }
```

A test (`test_agent_allowlist_fresh`) regenerates it in a temp dir and fails if it differs from the
committed copy — same pattern as `scripts/gen_techniques_md.py`.

**Verification.** Given `(technique_id, shell, command)` and the enrolled `sink_url`, the verifier:

1. Looks up the template by `technique_id`. Unknown id → **reject**.
2. Checks `shell` matches the template's shell.
3. Turns the template into a strict regex by escaping every literal character and replacing each
   placeholder with its character class:
   - `@@name@@` → `[A-Za-z0-9]{4,32}`
   - `@@hex@@` → `[0-9a-f]{8}`
   - `@@sink@@` → `re.escape(sink_url)` (the **exact** enrolled URL, nothing else)
4. `fullmatch` the received `command`. Anchored, whole-string. Match → **accept**; else **reject**.

Because the regex is `fullmatch` and every non-placeholder character is escaped, there is no room
for appended or injected text. Rejected by construction: `; calc`, `$(iwr ...)`, backticks,
`| iex`, extra arguments, a different URL, a `@@name@@` with a space or shell metacharacter, an
over-long name. Tests assert each of these is refused and that the exact generator output is
accepted.

The server runs the **same** verifier before dispatching (defence in depth: a corrupt DB row or a
future bug can't ship an illegal command either), and the generator already only ever produces
legal fills, so the three layers agree.

---

## 4. Sink fallback

Preflight records, per target, whether the target can reach the sink (reverse path, section 5.5).
The generator takes a `sink_reachable: bool`:

- **Reachable** (default): unchanged.
- **Unreachable**: for each technique tagged `needs_sink` (HTTP beacon, download cradle, exfil
  POST), the generator deterministically either swaps to a `fallback` variant that targets a
  `*.invalid` domain or a local-only action, or (no fallback) **skips** it and picks another
  technique so the campaign keeps its length. The answer key annotates the step:
  `"sink unreachable: beacon used DNS to spoor-c2.invalid"`.

Determinism is preserved: the swap is driven only by `random.Random(seed)` and the boolean, no
clock, no globals. A campaign **never stalls** because the network is one-way — a classic lab
reality (outbound-only target VLANs).

YAML gains optional `needs_sink: true` and `fallback: "<cmd with @@...@@ and *.invalid>"`, both
validated by `library.py` (the fallback goes through the same denylist + URL check).

---

## 5. Preflight v2: hop-by-hop diagnosis

Rebuilt around an explicit model: **Spoor host → network → target**, and the **reverse** path
**target → network → Spoor**. Every check says *status*, *what it means*, and *where the problem
most likely is*. Lives in `spoor/preflight.py` (rewritten) with a `Hop`/`Diagnosis` data model.

### 5.1 Agentless checks (ordered; stop early when later checks can't succeed)

1. **Name resolution** (only if a hostname, not an IP, was given).
2. **TCP connect** to 5985, 445, 135, classifying each:
   - **connected** → service reachable.
   - **refused (RST)** → host is up, service off or host firewall rejects → *fix on target*.
   - **timeout** (silently dropped) → a host firewall or a network/VLAN firewall.
   - Blame logic: if **any** port connects or refuses, the host is up, so blame the **target's
     host firewall** for the timed-out ports. If **all** time out: *"Nothing reaches this host:
     check routing / VLAN firewall between Spoor (`<ip>`) and the target, or that the host is on."*
3. **Authentication** (WinRM), distinguishing: bad credentials; account valid but **not admin**;
   **LocalAccountTokenFilterPolicy / UAC remote restrictions** (local account blocked over the
   network). Each maps to a specific fix.
4. **Command execution + output read**, per channel (WinRM; WMI + ADMIN$).
5. **Reverse path**: run one command on the target that fetches
   `@@sink@@/sink/preflight/<token>` and confirm Spoor's sink recorded the hit. On failure, report
   whether the target saw timeout / refused / DNS error, and suggest the **Spoor-host** firewall
   (esp. Docker Desktop on Windows) or a network rule. This is what catches the one-way network
   that would otherwise silently break beacons (feeds section 4).
6. **Clock skew, logging posture, Defender mode** (as today).

A new sink route `GET /sink/preflight/<token>` records the hit so step 5 can confirm it.

### 5.2 Agent checks

The agent reports its own view at enrollment and on demand (`/agent/v1/checkin`): can reach Spoor,
poll latency, clock skew, elevation, logging posture, Defender mode. The UI shows **last check-in**
and flags an agent **stale after 3 missed polls** (≈ 1 min at the slow end of the jitter).

### 5.3 Spoor-side self-checks (top of Targets + in preflight)

- `SPOOR_ADVERTISE_HOST` is set and **isn't** `127.0.0.1` / `localhost` when real targets exist
  (targets could never reach a loopback sink).
- **Docker Desktop detection** (e.g. `host.docker.internal` resolves): explain that
  `SPOOR_ADVERTISE_HOST` must be the host's **LAN IP** and the host OS firewall must allow inbound
  TCP `SPOOR_PORT`.
- Show the **container's IP** and the advertised host side by side, so a user can tell NAT from
  routing problems.
- Note that **ICMP / traceroute aren't used** (the container drops raw-socket capabilities); all
  checks are TCP connects and the HTTP reverse path.

### 5.4 Output

- A **hop diagram** per target:
  `Spoor (10.10.20.5) ──✓──▶ network ──✗ timeout──▶ win11-1:5985`, each hop coloured.
- A **plain-English verdict** and the single most-likely fix.
- **Generated fix snippets** with copy buttons, for the relevant place(s):
  - **Target** Windows firewall (PowerShell) with the exact ports and Spoor IP.
  - **Spoor host** firewall: Windows `New-NetFirewallRule`, or Linux `ufw` / `iptables`.
  - **Network** firewall: a rule table (source, destination, protocol, ports, direction) usable on
    UniFi / pfSense / OPNsense / anything, plus a VLAN-isolation note.
- A **"Network test only"** button runs just the TCP + reverse-path checks, before credentials are
  entered (so you can debug connectivity first, auth second).

### 5.5 CLI

`spoor doctor <host> [--user U]`, run as `docker compose exec spoor spoor doctor <host>`, prints
the same hop diagram + verdict + fix snippets in the terminal. It shares the preflight v2 engine;
with no `--user` it runs the "network test only" subset.

---

## Data model

New / changed tables (all additive; a migration backfills existing rows):

```sql
ALTER TABLE targets ADD COLUMN mode TEXT NOT NULL DEFAULT 'agentless';  -- existing rows
-- new rows are inserted with mode='agent' by the app default

CREATE TABLE agents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id     INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    agent_uid     TEXT NOT NULL UNIQUE,        -- opaque id in headers/URLs
    secret_enc    TEXT NOT NULL,               -- Fernet-encrypted per-agent HMAC secret
    run_as        TEXT NOT NULL,               -- 'spoor-agent' | 'SYSTEM'
    status        TEXT NOT NULL DEFAULT 'enrolling', -- enrolling|active|stale|removed
    hostname      TEXT, ip TEXT, os TEXT, elevated INTEGER,
    posture_json  TEXT,
    enrolled_at   REAL, last_seen REAL, missed_polls INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE enrollment_tokens (
    token       TEXT PRIMARY KEY,              -- single-use
    target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    run_as      TEXT NOT NULL,
    created_at  REAL NOT NULL, expires_at REAL NOT NULL,
    used_at     REAL                            -- NULL until burned
);
```

- `targets.preflight_json` gains `sink_reachable` and the v2 hop model (back-compatible: old rows
  just lack the new keys).
- `campaigns` gains `mode` (the campaign's transport); `steps.channel` takes the new value
  `agent`. The answer-key renderer shows mode + channel per step.
- Migration lives in `db.py` (`PRAGMA user_version`): bump to 1, `ALTER TABLE` guarded by a check
  so a fresh DB (which already has the column) and an old DB (which doesn't) both end up correct.
  Old DBs keep working; `get_settings()` already ignores unknown keys.

New settings keys: `agent_expiry_days` (7), `agent_poll_min`/`agent_poll_max` (10/20),
`agent_stale_polls` (3), `default_mode` (`agent`).

---

## Module layout

```
spoor/agent/__init__.py
spoor/agent/templates.py     # allowlist + verifier (safety rule 1)
spoor/agent/protocol.py      # HMAC sign/verify, nonce/skew/replay
spoor/agent/service.py       # enroll/poll/result/checkin logic (DB-facing)
spoor/agent/allowlist.json   # generated
spoor/web/agent_routes.py    # /agent/* FastAPI router (public, token/HMAC gated)
spoor/cli.py                 # `spoor doctor`
agent/agent.ps1              # the implant (embedded allowlist)
agent/install.ps1
agent/tests/Agent.Tests.ps1  # Pester
scripts/gen_agent_allowlist.py
scripts/Uninstall-SpoorAgent.ps1
```

`AgentExecutor` (a transport that enqueues a step for an agent to pull, rather than pushing) slots
into the existing `executors` dict so the scheduler routes by `target.mode` with no special-casing
in the scheduling loop.

---

## Phasing (one commit each)

0. Design doc (this file) + branch.
1. Data model + migration + answer-key mode/channel.
2. Template verification + allowlist generator + staleness/injection tests.
3. Agent protocol server (enroll/poll/result/checkin, HMAC, scope) + FakeAgent tests.
4. PowerShell agent + install/uninstall + Pester + CI.
5. Scheduler/executor integration (pause/kill/cleanup/uninstall parity).
6. Sink fallback in the generator.
7. Preflight v2 (hop model, classification, reverse path, self-checks, fix snippets).
8. `spoor doctor` CLI.
9. UI (mode choice, enroll flow, preflight v2 rendering).
10. Docs.
11. Verify, rebuild image, PR.

---

## v0.2 markers

Agent mode is the foundation for the roadmap items that stay **out of scope** here (CLAUDE.md):
a **beachhead implant** is an agent that was dropped by a technique rather than installed by the
user; **pivoting** is an agent relaying tasks to another host (`steps.source` already carries a
host id for exactly this). We leave `# v0.2:` markers where those hooks go — e.g. the agent's task
schema reserves a `source` field, and `AgentExecutor` keeps a single-target assumption with a
`# v0.2: pivot` note — and build **neither**.

## Non-negotiables preserved

- **Rule 1** — only technique IDs in; command text from YAML + placeholders; the agent re-verifies
  against the embedded template (section 3).
- **Rule 2** — scope guard on enrollment and before every dispatch.
- **Rule 3** — URLs are `@@sink@@` or `*.invalid`; the sink-fallback variants go through the same
  check.
- **Rule 4** — the denylist is unchanged; the agent can only run library techniques.
- **Rule 5** — fresh installs still start paused, `allow_system_changes=false`.
- **Rule 6** — cleanups run while paused, retry while offline, and the kill switch runs them now —
  through the agent's poll loop too.
- **Rule 7** — agent secrets are Fernet-encrypted at rest; never logged or rendered.
- **Rule 8** — banner unchanged.
