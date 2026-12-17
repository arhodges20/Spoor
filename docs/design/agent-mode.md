# Design: agent execution mode + preflight v2

Status: approved (with review adjustments: response binding, full-path signing, process-start replay floor, NAT-aware enrollment, locked-down service account) · Branch: `feat/agent-mode-and-preflight-v2`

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

"Add target → Agent" creates the target record and shows a copy-paste **elevated** PowerShell
one-liner:

```powershell
# shown in the UI, with the real host/token filled in
Set-ExecutionPolicy -Scope Process Bypass -Force; Invoke-WebRequest -UseBasicParsing `
  'http://<SPOOR_ADVERTISE_HOST>:<PORT>/agent/install.ps1?t=<token>' -OutFile "$env:TEMP\spoor-install.ps1"; `
  & "$env:TEMP\spoor-install.ps1"
```

The script is saved and run as a file rather than piped to `iex`, so `#Requires
-RunAsAdministrator` is honoured and a non-elevated run fails with a clear message instead of
half-installing. The installer deletes itself afterwards.

- The token is shown **once**. Only `sha256(token)` is stored; the page receives the plain token
  through a short-lived `HttpOnly`, `SameSite=Strict` cookie scoped to `/targets/<id>/agent`
  (never a URL, so it doesn't land in logs or history). Reloading after it expires offers
  "Create a new install command", which revokes the old token.

- The **enrollment token** is single-use, expires in 1 hour, and is scoped to that one target
  record. It only authorises `GET /agent/install.ps1` and one `POST /agent/v1/enroll`.
- The page polls (HTMX) and shows **"Waiting for check-in…"** until the agent enrolls, then flips
  to the agent card (last check-in, elevation, posture).

`install.ps1`:

1. Copies the agent to `%ProgramData%\Spoor\agent.ps1` and writes `%ProgramData%\Spoor\agent.json`
   (Spoor URL, agent id — **never the secret in cleartext**; see 2.3).
2. **Run-as choice** (default **dedicated local admin `spoor-agent`**, alternative `SYSTEM`):
   a dedicated profile means `HKCU` techniques land in a real user hive, which is better
   telemetry than `SYSTEM`'s. The account:
   - is local, in the local Administrators group, with a long random password generated on the
     target;
   - has its password stored **only in Task Scheduler's stored credentials** (set when the task is
     registered, then dropped from memory). Spoor never sees it; it is not in `agent.json`, the
     log, or the server DB;
   - is **denied interactive and RDP logon** (`SeDenyInteractiveLogonRight`,
     `SeDenyRemoteInteractiveLogonRight`, set via `secedit`), so it can't be used as a backdoor
     login — it can only run the scheduled task (a batch logon).
3. Registers a scheduled task **`Spoor Agent`** that runs the agent at startup and restarts on
   failure (`-RestartCount 999 -RestartInterval PT1M`, no execution time limit). Task Scheduler's
   restart-on-failure only covers a task that fails to *start*, so the task also has a 5-minute
   repeating trigger as a watchdog (`MultipleInstances IgnoreNew` makes it a no-op while the agent
   runs), and the agent's own main loop logs and retries anything unexpected after a minute.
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
checkin  POST /agent/v1/checkin     {hostname, ip, os, elevated, latency_ms, posture} -> {ok, checkin_s, config}
```

- **Enroll** returns a freshly generated **per-agent secret** (32 random bytes, base64). The
  server stores it Fernet-encrypted (safety rule 7); the agent stores it DPAPI-protected
  (`ConvertFrom-SecureString`, machine scope) in `agent.json`. The enrollment token is burned.
- **Poll** every **10–20 s, jittered**. The response lists the steps this agent should run now
  (only steps whose `due_at` has passed, in order, respecting pause/kill — the scheduler decides,
  not the agent). Empty list = nothing to do.
- **Enroll** is not HMAC-signed by the agent (it has no secret yet) but needs an `X-Spoor-Nonce`;
  the **response** is signed like every other response, keyed with the enrollment token's bytes,
  so the installer can tell the secret came from the Spoor that issued the token. Over plain HTTP
  this is trust-on-first-use: someone who can read the token *and* answer faster than Spoor could
  enroll a fake server. The one-hour, single-use token keeps that window small; TLS closes it.
- **Check-in** at startup and every 10 minutes: hostname, current IP, elevation, the round trip
  of the previous request, and the same read-only posture probes agentless preflight runs over
  WinRM (script-block logging, 4688 command lines, Sysmon, Defender). Spoor measures clock skew
  itself (its clock minus the request timestamp), refreshes the target's preflight rows from the
  report, and answers with the current poll settings. Unknown posture keys are dropped and values
  truncated.
- **Address changes (rule 2 for agent mode).** If a check-in reports an IP that is out of scope or
  is not the target record's address (DHCP moved the VM, or the agent was copied elsewhere), Spoor
  **holds** that agent's steps (polls return no tasks and say why) and fails its preflight until
  the address is right again. Steps are held rather than failed so cleanup still runs once it's
  fixed. Polls re-check the last reported address against the current scope too, so narrowing
  the scope takes effect before the next check-in.
- **Stale**: no contact for 3 × the slowest poll interval. A stale agent's target is not eligible
  for new campaigns; any poll or check-in makes it fresh again.
- **Result** posts the outcome of one step. Idempotent on `step_id` (a retried result after a
  dropped response is accepted, not double-counted).

#### Signing

Every signed request carries:

```
X-Spoor-Agent: <agent_id>
X-Spoor-Timestamp: <unix seconds>
X-Spoor-Nonce: <16 random bytes, hex>
X-Spoor-Sig: hex(HMAC_SHA256(secret, "spoor-req-v1\n" + timestamp + "\n" + nonce + "\n"
                              + METHOD + "\n" + path_with_query + "\n" + sha256hex(body)))
```

and every server response to the agent carries:

```
X-Spoor-Timestamp: <unix seconds>
X-Spoor-Sig: hex(HMAC_SHA256(secret, "spoor-resp-v1\n" + timestamp + "\n" + request_nonce + "\n"
                              + status_code + "\n" + sha256hex(body)))
```

- **What is signed**: the **full path including the query string** (exactly as sent, e.g.
  `/agent/v1/poll?x=1`), the method, a hash of the body, the timestamp and the nonce. The
  `spoor-req-v1` / `spoor-resp-v1` prefixes stop a request signature from ever validating as a
  response signature (or vice versa).
- **Responses are bound to their request**: the response MAC covers the **request's nonce**. The
  agent only accepts a response whose signature verifies against the nonce it just sent, so a
  captured signed response can't be replayed to an agent later (a fresh poll has a fresh nonce).
  The agent **rejects unsigned or badly-signed responses** and does not act on them — this is what
  stops a man-in-the-middle (or a stray proxy) from injecting tasks.
- **Skew**: reject if `|now − timestamp| > 300 s` (5 min), both directions (server and agent).
- **Replay**: reject a `(agent_id, nonce)` already seen inside the skew window. The server keeps an
  in-memory nonce cache (TTL = skew window). **It also rejects any request whose timestamp is
  earlier than the server process's start time**, so a restart (which empties the cache) can't
  re-open a replay window: anything signed before the restart is refused outright.
- **Error paths**: bodies over 64 KB are refused while streaming (before buffering), non-JSON or
  non-object bodies get 400 after authentication, refusals are unsigned 401s with a reason in the
  server log, and past 30 failures a minute from one address Spoor answers 429 without logging
  each. A result is accepted only for a step of the agent's own target that was handed out
  (`dispatched`); anything else is a no-op. A replaced or removed agent gets a signed `410
  {"control": "stop"}` on every endpoint.
- **Comparison** is constant-time everywhere (`hmac.compare_digest` in Python; a byte-wise XOR
  accumulator in PowerShell, never `-eq` on the strings).
- **Integrity, not confidentiality**: plain HTTP gives integrity and authenticity (nobody can
  change or inject a task, or forge a result) but **not confidentiality** — commands, technique
  IDs and output are visible to anyone sniffing the lab network. That is acceptable for a lab
  whose whole purpose is generating observable activity, and nothing secret is ever sent after
  enrollment (the secret itself only crosses the wire once, in the enroll response). TLS is a
  later option (`# v0.2: tls`), not part of this change.

#### Safety rule 1, end to end

The server only ever sends `{step_id, technique_id, shell, command}` where `command` is the YAML
template with generator placeholders filled — exactly what the agentless path would run. But we do
**not** trust the transport. The agent carries an **embedded allowlist** (technique id → shell →
command template) generated from the YAML at build time, and before running anything it
re-verifies that the received `command` is a legal fill of that technique's template. See
section 3. Anything that doesn't match is **refused and reported** (`status=refused`), never run.

#### Scope guard on enrollment

Docker NAT matters here: on Docker Desktop (and some bridge setups) the container sees the
**Docker gateway** as the TCP source, not the agent's real IP, so requiring the source IP to be
the target would break enrollment for a common setup. The rule is:

1. The agent's **self-reported IP** must be private, inside the scope allowlist, **and match the
   target record** (the address the target's host resolves to). Otherwise refuse.
2. The **TCP source IP** is then classified:
   - equal to the reported IP → verified; accept.
   - a **Docker gateway / NAT address** (the container's default gateway, or inside a Docker
     bridge network the container is attached to) → accept on the reported IP alone, and record
     `source_verified = false` so the target shows **"source IP not verifiable (NAT)"**.
   - any **other routable private address** that differs from the reported IP → **refuse**
     (someone else on the lab network is trying to enroll as this target).
   - a public address → refuse (it can't be NAT inside a lab).

Reuses `spoor/scope.py`. Tests cover the verified, NAT, mismatched-private and public cases.

### 2.3 Lifecycle

- **Pause**: the scheduler stops handing out new *attack* steps; **cleanup steps still poll out and
  run** (safety rule 6). The agent itself has no say — it just polls and runs what it's given.

  *As built (phase 10):* pause holds the campaigns that were running when it was switched on, but
  **"Run campaign now" works while paused**. Before this, a fresh install (which starts paused,
  rule 5) could create a manual campaign whose attack steps never ran. Each switch into paused bumps
  a `pause_seq` setting; a manual campaign started while paused records the current value in
  `campaigns.paused_run`, and `due_steps(..., pause_seq=...)` lets that campaign's steps through
  until the next pause. Automatic campaigns are never created while paused. Cleanup always runs;
  the kill switch still aborts everything pending. The same rule applies to both modes (the
  scheduler's dispatch and the agent's `next_task` share `due_steps`).
- **Kill switch**: aborts pending steps and runs pending cleanups immediately, same as agentless.
  The next poll returns the cleanup steps (and a `control: "killed"` hint so the agent can quiet
  its loop).
- **Uninstall** (UI button on the agent page and the Targets menu): cancels the target's pending
  attack steps (`aborted`, "agent uninstalled"), makes its pending cleanup due now and marks the
  agent `uninstalling`. Polls then hand out only cleanup (even while paused) with `more: true`, and
  once no cleanup is open the next poll answers `control: "uninstall"`: the agent runs
  `Uninstall-SpoorAgent.ps1` from a one-shot SYSTEM task (removing the scheduled task, the
  `%ProgramData%\Spoor` tree and the `spoor-agent` account) and exits. Spoor marks it `removed`
  and answers any later request with `410 {"control": "uninstall"}` in case the first answer was
  lost; a *replaced* agent (a newer install on the same machine owns the task now) gets `410
  {"control": "stop"}` instead. If the agent's address is held by the scope guard, its cleanup
  can't run there: those steps are failed with the reason (visible in the answer key) and the
  agent is still told to remove itself. `scripts/Uninstall-SpoorAgent.ps1` does the same removal
  by hand.
- **Deleting a target** with a working (not stale) agent is refused: uninstall first, so nothing
  is orphaned. If the agent is stale (the machine is gone), delete is allowed and the page says the
  agent removes itself after `agent_expiry_days` without contact if the machine ever returns.
- **Offline**: an agent's pending cleanup is never skipped (rule 6); a cleanup handed out with no
  result for 10 minutes goes back in the queue, exactly as for agentless steps.
- **Self-expiry**: if the agent can't reach Spoor for **7 days** (configurable
  `agent_expiry_days`), it uninstalls itself. This guarantees no orphaned implant outlives a lab.
- **Known Spoor infrastructure** (documented in `docs/TARGET_SETUP.md` so hunters can tell
  setup artifacts from campaign activity, and **all removed by uninstall**):
  - the local account `spoor-agent` (and its profile under `C:\Users\spoor-agent`);
  - the scheduled task `\Spoor Agent`;
  - the folder `%ProgramData%\Spoor\` (`agent.ps1`, `agent.json`, `logs\`);
  - the user-rights assignments that deny the account interactive/RDP logon;
  - HTTP traffic from the target to `SPOOR_PORT` on `/agent/v1/*`.
- **Logging**: a small **rotating** log at `%ProgramData%\Spoor\logs\agent-*.log` (5 × 256 KB).
  **Never** logs the secret, the DPAPI blob, or command output beyond a short, truncated echo.

---

## 3. Template verification (safety rule 1 end-to-end)

This is the security core. It lives in `spoor/agent/templates.py` (Python, for the server-side
test and the generator) and is mirrored in the agent's PowerShell (`Test-SpoorCommand`).

**Build-time allowlist.** `scripts/gen_agent_allowlist.py` reads `spoor/techniques/*.yaml` and
rewrites a generated block inside `agent.ps1` (between `BEGIN/END GENERATED ALLOWLIST` markers):

```json
{ "<technique-id>": { "shell": "cmd|powershell|powershell_encoded", "run": "<template>", "cleanup": "<template or null>" } }
```

A step names its **phase** (`run` or `cleanup`), so a cleanup command can only ever be the
technique's own cleanup template. A test fails if the embedded block differs from what the
library produces now, the same pattern as `scripts/gen_techniques_md.py`.

**Shared test vectors.** The same script writes `tests/agent/vectors.json`: request/response MACs,
~100 command cases (every generated fill plus injections: `; calc`, `&`, `| iex`, `$(...)`,
backticks, extra arguments, newlines, prefixes, truncation, case changes, the wrong shell, phase,
technique or sink) and sink-URL cases, each with the Python verdict. pytest checks the file is
fresh; the Pester tests run the PowerShell agent against it, so the two implementations cannot
drift apart silently.

**The sink URL is constrained too.** `@@sink@@` is the one placeholder whose value isn't a narrow
character class, so the URL itself must be a plain `http(s)://host[:port]/path` with no quotes,
spaces, query string or shell metacharacters (`SINK_URL_PATTERN`). `SPOOR_ADVERTISE_HOST` is
validated at startup (a host name, IPv4 or IPv6 address, nothing else), the verifier refuses every
command if the enrolled sink URL doesn't match the pattern, and the installer refuses to enroll
with one.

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

Preflight records, per target, whether the target can reach the sink (reverse path, section 5.1
step 5; for agent targets, the agent's own probe at check-in). It is stored as
`targets.sink_reachable`: `NULL` = never tested (treated as reachable), `1` = reachable,
`0` = unreachable.

- **Reachable or unknown**: the plan is byte-for-byte what it was before this feature; the
  substitution code consumes no randomness in that case.
- **Unreachable**: after the target is chosen, every chosen technique whose command uses
  `@@sink@@` (the derived `Technique.needs_sink` property, no YAML flag needed) is replaced:
  1. by its `fallback:` technique when it names one (HTTP beacon → DNS beacon to a `*.invalid`
     name; download cradle / exfil POST → the same command shape aimed at `*.invalid`), or
  2. otherwise by a weighted pick of another technique of the same tactic that needs no sink, or
  3. if the tactic has nothing offline, the step is dropped and the plan says so.
  Sink-needing noise is simply left out. A campaign therefore **never stalls** on a one-way
  network (a common lab reality: outbound-only target VLANs).

The answer key carries the explanation per step (`Step.note`, e.g. *"Sink unreachable: HTTP beacon
to sink replaced by DNS beacon (.invalid)."*) and per campaign (`Plan.notes`), stored in
`steps.note` / `campaigns.notes_json` and shown on the campaign page.

YAML: `fallback: <technique id>` on the original and `fallback_only: true` on variants that exist
only as substitutes (never picked on their own). Fallback variants are ordinary techniques, so they
go through the same denylist, URL (`*.invalid`) check and agent allowlist as everything else.
`library.check_fallbacks` refuses a fallback that is missing, needs the sink itself, belongs to
another tactic, or modifies the system when the original does not.

Determinism: the swap is driven only by `random.Random(seed)` and the stored flag (no clock, no
globals), so the same seed and flag always give the same plan.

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

As built (phase 9):
- The command is `spoor.cli`, installed as the `spoor` console script; `python -m spoor` also
  works.
- The password is always prompted for (getpass) and is never an option, so it can't leak into
  shell history or `ps`.
- The scope allowlist and channels come from Settings in the shared database. `--channels`
  overrides the channels.
- A reverse-path hit recorded by the running server counts, because both use the same database.
- `--json` prints the stored report format. Colour is used only on a TTY, and `NO_COLOR` is
  honoured.
- Exit codes: 1 when blocked, 2 on a usage error, 0 otherwise.

### 5.6 As built (phase 8)

- **Modules.** `spoor/hops.py` is the network layer: the TCP outcome classifier, blame logic,
  the `Check` / `Path` / `Verdict` / `Fix` / `Report` model, Spoor-side self-checks and the
  fix-snippet builders. `spoor/preflight.py` runs the agentless checks on top of it, and
  `agent.service.agent_report` builds the agent-mode report. The report is stored as
  `targets.preflight_json` with `"v": 2`. v1 lists still read through `Target.preflight`.
- **One verdict, nothing hidden.** The verdict is the first *blocking* problem in hop order, or
  else the first warning. Every other problem is listed under it as "Also: …". A blocked reverse
  path is a warning, not a failure: campaigns still run with the sink fallback (section 4).
- **The login (3).** WinRM answers 401 for a wrong password and for a non-admin alike, so the SMB
  login on 445 breaks the tie:
  - `STATUS_LOGON_FAILURE` means a wrong password.
  - Other statuses mean an account problem (disabled, locked, blank password, …), named as such.
  - Login accepted but `ADMIN$` denied means the account isn't an administrator. For a *local*
    account it can also be UAC remote restrictions (LocalAccountTokenFilterPolicy). Spoor can't
    tell those two apart from outside without admin rights, and the panel says so. The account fix
    covers both.
  - With 445 closed, the WinRM 401 is reported as ambiguous, with a hint to open 445.
- **Reverse path (5).** A fixed, read-only PowerShell probe runs on the first working channel:
  WinRM, or WMI with an encoded command. It fetches `<sink>/preflight/<16 hex>` through the
  default proxy settings and prints `ok | http | timeout | refused | unreachable | dns | error`.
  The sink records the hit (kind `preflight`), and the target counts as reachable only if the
  hit arrived. So a proxy answering in Spoor's place is caught. The result sets
  `targets.sink_reachable`.
- **Agent mode.** At each check-in the agent runs `Test-SpoorSinkPath`, the same probe with the
  same outcome words, and sends `{token, result}`. The server checks the token against the sink's
  hits. The agent's own traffic bypasses the proxy, so when polls work but the probe doesn't, the
  verdict names the target's proxy rather than a firewall. A stale agent's verdict points at the
  VM, the task, or the target → Spoor path, with the Spoor-host and network fixes. "Re-check"
  recomputes the report from the agent's last check-in.
- **Network test only** runs name resolution, scope and the three TCP probes: nothing that needs
  a login. The reverse path needs code running on the target, so it is marked "needs a login".
  A clean network test keeps an earlier full pass/warn rather than resetting the target to
  "not checked".
- **Fix snippets** are generated per place:
  - **Target firewall:** PowerShell rules for exactly the ports that failed at the target,
    allowed from Spoor's IP, plus `Enable-PSRemoting` / `LanmanServer` when a port was refused.
  - **Spoor host:** `New-NetFirewallRule`, an `iptables` rule in the `DOCKER-USER` chain
    (Docker-published ports bypass INPUT/ufw), and `ufw` for non-Docker installs.
  - **Network:** a rule table, with the WMI dynamic RPC range when WMI is enabled, plus the VLAN
    note.
  - **Account:** `Add-LocalGroupMember` by SID, plus LocalAccountTokenFilterPolicy for local
    accounts.

  The downloadable fix script still bundles the target-side sections only.

### 5.7 UI as built (phase 10)

- **Mode choice:** the target form (Targets page and wizard step 2) shows an Agent/Agentless
  segmented control above a two-card comparison (setup, network, what gets installed, telemetry).
  Fields and the setup hint follow the choice: agent targets get the "runs as" picker and a note
  that a single-use, one-hour install command comes next; agentless targets get the credentials
  and the `Enable-SpoorTarget.ps1` callout.
- **Settings → Agents:** poll interval (min/max jitter), stale-after (missed polls) and
  self-uninstall days, each range-checked server-side (max ≥ min).
- **Campaign detail:** the hunting pivots depend on the campaign's mode: `powershell.exe`
  running `agent.ps1` as the parent and `spoor-agent`/SYSTEM as the account for agent campaigns;
  `wsmprovhost.exe`/`WmiPrvSE.exe` and type-3 logons for agentless. The agent's own polls are
  called out as setup traffic, not campaign activity.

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
    status        TEXT NOT NULL DEFAULT 'active', -- active|uninstalling|removed|replaced
    hostname      TEXT, ip TEXT, source_ip TEXT, os TEXT, elevated INTEGER,
    posture_json  TEXT,
    source_verified INTEGER,                   -- 0 when enrolled through Docker NAT
    enrolled_at   REAL, last_seen REAL
);
-- "stale" is derived, not stored: now - last_seen > agent_poll_max * agent_stale_polls.

CREATE TABLE enrollment_tokens (
    token_hash  TEXT PRIMARY KEY,              -- sha256 of the single-use token
    target_id   INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    run_as      TEXT NOT NULL,
    created_at  REAL NOT NULL, expires_at REAL NOT NULL,
    used_at     REAL,                          -- NULL until burned
    refused_reason TEXT                        -- why enrollment was refused (shown in the UI)
);
```

- `targets.preflight_json` gains the v2 hop model (back-compatible: old rows just lack the new
  keys); the reverse-path result is also kept as its own column `targets.sink_reachable` so the
  generator can read it. `steps.note` and `campaigns.notes_json` hold the sink-fallback notes.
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

**Pull, not push.** Agent steps are stored with `channel = 'agent'`. `Scheduler.dispatch` skips
them (the push executors never see them); `POST /agent/v1/poll` hands the next due step to the
agent through `service.next_task`, which applies the same rules the scheduler does: cleanup-only
while paused, one step at a time per target, a scope re-check before every hand-out, and a
server-side template check. Results go through the same `classify()` as the push executors, so
the answer key, retry and "lost step" housekeeping are shared. (An earlier draft of this doc had
an `AgentExecutor` in the executors dict; the pull model is simpler because the server never has
to hold a connection open to a host.)

**Pester.** `tests/agent/Agent.Tests.ps1` dot-sources `agent.ps1 -NoMain` and checks request and
response MACs, `Test-SpoorResponse` (unsigned, replayed to another nonce, wrong key, tampered
body or status, stale), every command and sink-URL case in `tests/agent/vectors.json`, launch
lines, that a tampered task never starts a process, timeout clamping, 410/uninstall handling,
self-expiry, log rotation, and that the scripts parse. HTTP, processes and uninstall are mocked.
CI runs it with `pwsh` on `ubuntu-latest` (job `agent`).

Actual layout: the PowerShell lives in `spoor/agent/ps/` (packaged with the wheel, so the image
serves it) and `scripts/gen_agent_allowlist.py` writes both the allowlist block inside
`agent.ps1` and the `scripts/Uninstall-SpoorAgent.ps1` copy; tests fail if either is stale. A
`refused` step status records a command the agent (or server) declined to run.

---

## Phasing (one commit each)

0. Design doc (this file) + branch.
1. Data model + migration + answer-key mode/channel.
2. **Thin vertical slice**: enroll → poll → run one technique → result → answer key, end to end,
   with a minimal PowerShell agent, so it can be tried against a real VM early. Includes the core
   of template verification and signing (only what the slice needs), each with tests.
3. Template verification completed: allowlist generator + staleness test + full injection tests.
4. Agent protocol hardening (checkin, NAT handling, all error paths) + FakeAgent tests.
5. PowerShell agent completed + install/uninstall + Pester + CI.
6. Scheduler/executor parity (pause/kill/cleanup/uninstall).
7. Sink fallback in the generator.
8. Preflight v2 (hop model, classification, reverse path, self-checks, fix snippets).
9. `spoor doctor` CLI.
10. UI (mode choice, enroll flow, preflight v2 rendering).
11. Docs.
12. Verify, rebuild image, PR.

---

## v0.2 markers

Agent mode is the foundation for the roadmap items that stay **out of scope** here (CLAUDE.md):
a **beachhead implant** is an agent that was dropped by a technique rather than installed by the
user; **pivoting** is an agent relaying tasks to another host (`steps.source` already carries a
host id for exactly this). We leave `# v0.2:` markers where those hooks go — e.g. the agent's task
schema reserves a `source` field, and `service.next_task` keeps a single-target assumption with a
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
