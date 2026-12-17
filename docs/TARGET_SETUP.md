# Target setup

Each target runs in one of two modes, and you can mix them in one lab:

- **[Agent](#agent-mode)** (the default for new targets): a small PowerShell agent on the target
  polls Spoor for steps and runs them locally. One outbound port, no inbound rules, no
  credentials stored in Spoor.
- **[Agentless](#agentless-mode)**: Spoor reaches into the target over WinRM and/or WMI with a
  local-admin account. Nothing is installed; it needs inbound remote-management access.

The [logging checklist](#logging-checklist) applies to both. When something doesn't connect,
see [Troubleshooting with preflight](#troubleshooting-with-preflight).

## Supported targets (v0.1)

- Windows 10 / 11, Windows Server 2016+, with Windows PowerShell 5.1 (built in).
- Workgroup or domain-joined.
- A lab VM you own, **snapshotted first**.

---

## Agent mode

### What it needs

| Direction | Port | Why |
|---|---|---|
| Target → Spoor | TCP `SPOOR_PORT` (8000) on `SPOOR_ADVERTISE_HOST` | Install download, enrollment, polls, results, and the sink (beacons, staging, exfil) |

That's all. No inbound rules on the target and no account for Spoor to log in with. If the
Docker host has a firewall (Docker Desktop on Windows always does), it must allow inbound TCP
8000 from the lab; preflight tells you when it doesn't.

### Install

1. **Targets → Add target** (or the guided setup's target step). Leave **How Spoor reaches it**
   on **Agent**, enter the VM's IP or hostname, and choose what the agent **runs as**:
   - **`spoor-agent`** (default, recommended): a dedicated local admin. Techniques that write to
     `HKCU` land in a real user profile, which is better telemetry.
   - **SYSTEM**: no extra account; `HKCU` techniques land in SYSTEM's hive.
2. Spoor shows a one-line install command. Copy it into an **elevated** Windows PowerShell on
   the target:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force; Invoke-WebRequest -UseBasicParsing 'http://192.168.56.2:8000/agent/install.ps1?t=<token>' -OutFile "$env:TEMP\spoor-install.ps1"; & "$env:TEMP\spoor-install.ps1"
   ```
   The token is **single use**, valid for **one hour**, and only works for that one target. The
   installer is saved to a file and run (not piped into `Invoke-Expression`), so you can read it
   first, and a non-elevated run fails cleanly instead of half-installing. It deletes itself
   afterwards.
3. **Agent enrolled** means the token was consumed. **Agent connected** requires a first
   report and recent contact. If the installer fails, review the
   [partial installation checklist](FIRST_RUN.md#if-setup-stops-after-enrollment).

If the token expires or is used up, open the target's agent page (Targets → ⋯ → **Install agent**) and press **New install
command**; the old token stops working.

### Enrollment checks

At enrollment Spoor applies the scope guard to the address the agent reports. That address must be
private, inside your allowlist, and match the target record. Spoor also compares it with the TCP
source address of the request:

- If the source is a different, routable private address, enrollment is **refused** and the
  agent page says why.
- If the source is a Docker gateway / NAT address (common with Docker Desktop), Spoor accepts
  the reported address and shows *Source IP not verifiable (NAT)* on the target.

### Known Spoor infrastructure

The installer creates exactly these, so hunters can tell **setup artifacts** from **campaign
activity**. Uninstall removes all of them.

| Artifact | Details |
|---|---|
| Folder `%ProgramData%\Spoor\` | `agent.ps1`, `Uninstall-SpoorAgent.ps1`, `agent.json` (Spoor URL, agent id, DPAPI-protected secret), `logs\agent.log` (rotating; never contains secrets or command output). ACL: SYSTEM and Administrators only |
| Scheduled task `\Spoor Agent` | Runs `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "%ProgramData%\Spoor\agent.ps1"` at startup, restarts on failure, plus a 5-minute watchdog trigger (a no-op while the agent runs) |
| Local account `spoor-agent` | Only when run-as is `spoor-agent`. Local admin with a long random password generated on the target. **The password lives only in Task Scheduler's stored credentials**: Spoor never sees it, and it isn't in `agent.json`, the log or Spoor's database. The account is **denied interactive and RDP logon** (`SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`), so it can't be used as a backdoor login |
| Network | HTTP polls to `SPOOR_ADVERTISE_HOST:SPOOR_PORT/agent/v1/*` every 10–20 s (jittered; Settings → Agents) |

During uninstall a one-shot task `\Spoor Agent Uninstall` briefly appears; it removes itself too.

### How it talks to Spoor

The agent polls `/agent/v1/poll` and posts results to `/agent/v1/result`. Every request is
HMAC-SHA256 signed (timestamp, nonce, method, full path with query, body hash); Spoor rejects
clock skew over 5 minutes and replayed nonces. Every response is signed too, bound to the
request's nonce, and the agent ignores unsigned or invalid ones.

Before running anything, the agent checks the command against an **embedded allowlist** of
technique templates generated from the same YAML library: `@@name@@` may only be
`[A-Za-z0-9]{4,32}`, `@@hex@@` only `[0-9a-f]{8}`, and `@@sink@@` only the Spoor URL it enrolled
with. Anything else (a `; calc`, `$(...)`, backticks, extra arguments, an unknown technique) is
refused, reported to Spoor and shown as **refused** in the answer key.

> Plain HTTP gives integrity but not confidentiality: commands are visible on the wire (which is
> also good telemetry). TLS is a later option.

### Lifecycle

- **Pause / kill switch** behave exactly as in agentless mode: the agent only runs what Spoor
  hands out, and cleanup is always handed out.
- **Stale:** after 3 missed polls (Settings → Agents) the target shows *stale* and gets no new
  campaigns until it checks in again.
- **Uninstall** (Targets → ⋯ → **Uninstall agent**, or the agent page): Spoor cancels the
  target's pending attack steps, runs its pending cleanup first, then tells the agent to remove
  its task, folder and account.
- **Manual uninstall:** if Spoor is gone, run `scripts\Uninstall-SpoorAgent.ps1` (also saved as
  `%ProgramData%\Spoor\Uninstall-SpoorAgent.ps1`) in an elevated PowerShell. It's safe to run
  twice. It can't run pending campaign cleanups; use Spoor's button when Spoor is reachable.
- **Self-expiry:** an agent that can't reach Spoor for **7 days** (Settings → Agents) uninstalls
  itself, so a forgotten VM doesn't keep it forever.
- **Reinstall:** installing again on the same machine replaces the old agent.

### What agent steps look like

| Shell | Process tree on the target |
|---|---|
| `cmd` | `svchost.exe (Schedule)` → `powershell.exe … -File …\Spoor\agent.ps1` → `cmd.exe /c …` |
| `powershell` | … `agent.ps1` → `powershell.exe -NoProfile -NonInteractive -Command "…"` |
| `powershell_encoded` | … `agent.ps1` → `powershell.exe -NoProfile -EncodedCommand …` |

Steps run as `spoor-agent` (or SYSTEM) with no network logon. The answer key's channel is `agent`.

---

## Agentless mode

### What it needs

- A lab-only **local admin** account (e.g. `.\spoor-svc`) or a domain account that is local
  admin. Authentication is **NTLM** (Kerberos is planned). Don't reuse a real admin's password.
- Inbound access from the Spoor host only:

| Port | Used by | Why |
|---|---|---|
| TCP 5985 | WinRM channel, preflight posture checks | WS-Management over HTTP (NTLM-encrypted messages) |
| TCP 135 + dynamic RPC (49152–65535) | WMI channel | DCOM activation of `Win32_Process.Create` |
| TCP 445 | WMI channel, preflight login check | Read command output back from `ADMIN$`, then delete it |

The target also makes outbound HTTP to `SPOOR_ADVERTISE_HOST:SPOOR_PORT` (beacons, staged script,
exfil POSTs to the sink) and DNS lookups for `*.invalid` names (which fail by design). If that
path is blocked, campaigns still run: sink techniques switch to offline variants.

### Quick setup: `scripts/Enable-SpoorTarget.ps1`

Copy `scripts/Enable-SpoorTarget.ps1` to the target and run it in an **elevated** PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Enable-SpoorTarget.ps1 -SpoorHost 192.168.56.2 -CreateUser spoor-svc -EnableLogging
```

| Switch | Effect |
|---|---|
| `-SpoorHost <ip>` | (required) the only address the new firewall rules allow |
| `-CreateUser <name>` | creates a local admin account (prompts for a password); implies `-LocalAccount` |
| `-LocalAccount` | sets `LocalAccountTokenFilterPolicy=1` so a local admin gets a full token remotely |
| `-EnableLogging` | turns on PowerShell script-block logging (4104) and 4688 command-line auditing |

It prints every change and records the original values in
`C:\ProgramData\Spoor\target-state.json`. `scripts/Disable-SpoorTarget.ps1` restores them
(`-RemoveUser` also deletes the account it created; `-KeepLogging` leaves logging on).

Then **Targets → Add target**, choose **Agentless**, enter the host and credentials, and
**Run preflight**. If it still shows ✗, the preflight panel gives copy-paste fixes for the hop
that's blocked, and **Fix script** (Targets → ⋯) downloads a tailored script with only the
target-side sections that failed.

### Manual setup (what the script does)

```powershell
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Item WSMan:\localhost\Service\Auth\Basic $false
Set-Item WSMan:\localhost\Service\AllowUnencrypted $false
New-NetFirewallRule -DisplayName 'Spoor WinRM' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort 5985 -RemoteAddress 192.168.56.2 -Action Allow
New-NetFirewallRule -DisplayName 'Spoor RPC Endpoint Map' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort RPCEPMap -RemoteAddress 192.168.56.2 -Action Allow
New-NetFirewallRule -DisplayName 'Spoor RPC Dynamic' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort RPC -RemoteAddress 192.168.56.2 -Action Allow
New-NetFirewallRule -DisplayName 'Spoor SMB' -Group Spoor -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.2 -Action Allow
# Local accounts only:
New-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force
```

### What agentless steps look like

| Channel | Shell | Process tree on the target |
|---|---|---|
| WinRM | `cmd` | `svchost.exe (WinRM)` → `winrshost.exe` → `cmd.exe /c …` |
| WinRM | `powershell` | runs inside `wsmprovhost.exe` (no child process; see 4104) |
| WinRM | `powershell_encoded` | `winrshost.exe` → `cmd.exe` → `powershell.exe -NoProfile -EncodedCommand …` |
| WMI | any | `WmiPrvSE.exe` → `cmd.exe /Q /c … 1> \\127.0.0.1\ADMIN$\__<ts> 2>&1` |

Every step is a network logon (4624 type 3, plus 4672) from the Spoor host. WMI returns no exit
code, so Spoor judges WMI step status from the output.

### Tear-down

Run `scripts/Disable-SpoorTarget.ps1` (add `-RemoveUser`), or simply revert the VM snapshot.

---

## Logging checklist

Spoor's value is in what your sensors record. Before the first campaign, check:

- [ ] **Sysmon** installed with a community config (e.g. SwiftOnSecurity or Olaf Hartong's
      sysmon-modular). Spoor never downloads anything; install it yourself. Key events:
      1 process create, 3 network connection, 11 file create, 13 registry value set,
      22 DNS query.
- [ ] **PowerShell script-block logging** (Microsoft-Windows-PowerShell/Operational **4104**).
      Essential in agentless mode: `powershell`-shell steps over WinRM run *inside*
      `wsmprovhost.exe`, so they create no new process and 4104 is where you'll see them. In
      agent mode it also shows the agent's own script (known infrastructure).
- [ ] **Process creation auditing with command lines** (Security **4688** +
      `ProcessCreationIncludeCmdLine_Enabled=1`), useful if you don't run Sysmon.
- [ ] Agentless: **logon events** 4624 (type 3) / 4672 from the Spoor host IP.
- [ ] **Scheduled task events** 4698/4699 (needs "Audit Other Object Access Events").
- [ ] Your SIEM agent (Elastic Agent/Defend, Wazuh, Splunk UF, ...) ships the Sysmon, PowerShell
      and Security channels, and you can search them.
- [ ] **EDR in detect-only / audit mode** for first runs. Prevent mode works, but blocked steps
      show as *attempted/blocked* in the answer key (which is itself valid telemetry). An EDR may
      also quarantine `agent.ps1`; add an exclusion for `%ProgramData%\Spoor` if it does.
- [ ] Clocks in sync (`w32tm /resync`); preflight warns above 2 minutes of skew, and agent
      requests more than 5 minutes off are rejected.

Preflight reports the logging posture it can see (script-block logging, command-line auditing,
Sysmon, Defender state) for both modes.

---

## Troubleshooting with preflight

Every target has a **preflight** panel (Targets → **Preflight checks** under the target, or
⋯ → **Run preflight**). It
checks the path one hop at a time and stops blaming the wrong place:

```
Spoor (10.10.20.5) ──✓──▶ network ──✗ timeout──▶ win11-1:5985
```

followed by a **plain-English verdict** (which hop is blocked and where to fix it: the network,
the target, the target account, or the Spoor host) and **fix snippets** with copy buttons.

### What it checks

**Agentless targets**, in order:

1. **Name resolution** of the target, and the **scope** guard.
2. **TCP 5985, 445 and 135**, each classified as *connected*, *refused* or *timeout*. If any
   port answers, the host is up and the timeouts are the **target's firewall**. If every port
   times out, nothing reaches the host: check routing or a VLAN firewall between Spoor and the
   target, or whether the VM is on.
3. **The login**: wrong user/password vs. *not an administrator* vs. a local admin filtered by
   UAC (`LocalAccountTokenFilterPolicy`). This uses the SMB login on 445; with 445 closed a WinRM
   401 is reported as ambiguous.
4. **Run a command and read its output** on each enabled channel (WinRM; `ADMIN$` + WMI).
5. **Reverse path**: the target fetches `http://<SPOOR_ADVERTISE_HOST>:8000/sink/preflight/<token>`
   and Spoor confirms it saw the hit. On failure it says whether the request timed out, was
   refused, or the name didn't resolve, and points at the Spoor host's firewall (Docker Desktop
   on Windows) or a network rule. A broken reverse path is a warning, not a failure: campaigns
   still run with offline variants of the sink techniques.
6. **Clock skew and logging posture** (script-block logging, command-line auditing, Sysmon,
   Defender).

**Network test only** runs steps 1–2 without logging in.

**Agent targets** are judged from the agent's own check-ins: whether it reaches Spoor and how
recently (stale after 3 missed polls), round-trip time, clock skew, whether it runs elevated, its
logging posture and Defender state, its address and source verification, and whether it reached
the sink the way techniques will.

### Spoor's own side

The top of the Targets page and every preflight show problems that would break every target:

- `SPOOR_ADVERTISE_HOST` not set, or set to loopback while targets exist (targets would beacon
  to themselves).
- **Docker Desktop** detected: containers there sit behind a VM and NAT, so targets must use
  the Windows host's **LAN IP**, and Windows Firewall must allow inbound TCP 8000.
- The container's own addresses next to the advertised host, so you can spot a mismatch.
- Spoor doesn't use ICMP or traceroute: lab firewalls often drop them, so a failed ping proves
  nothing. Every check is the real TCP or HTTP connection a step would make.

### Fix snippets

Depending on the blocked hop, the panel offers:

- **Target firewall** (PowerShell): the exact `New-NetFirewallRule` lines for the ports that
  timed out, limited to Spoor's address, or `Enable-PSRemoting` / restarting `LanmanServer` for
  ports that refused.
- **Spoor host firewall**: Windows `New-NetFirewallRule` for Docker Desktop, Linux `ufw`, or
  `iptables` on the `DOCKER-USER` chain.
- **Network**: a rule table (source, destination, port, why) for your router or VLAN firewall,
  including the WMI dynamic RPC range, plus a VLAN note.
- **Account**: add the account to local Administrators (by SID, so it works in any language) and,
  for local accounts, `LocalAccountTokenFilterPolicy`.

### From a terminal: `spoor doctor`

The same checks, without the browser:

```bash
docker compose exec spoor spoor doctor 192.168.56.10
```

```bash
docker compose exec spoor spoor doctor 192.168.56.10 --user 'LAB\spoor-svc'
```

Without `--user` it runs the network test only. With `--user` it asks for the password
interactively (it never takes one as an argument, so it can't end up in shell history). Add
`--channels winrm` to test one channel and `--json` for machine-readable output. The exit code is
1 when a hop fails. The scope guard applies exactly as in the UI.

### Agent-specific problems

| Symptom | Likely cause | Fix |
|---|---|---|
| Stuck on **Waiting for check-in…** | The target can't reach Spoor on TCP 8000 | On the target: `Test-NetConnection 192.168.56.2 -Port 8000`. Fix the Spoor host firewall (Docker Desktop!) or the network rule; check `SPOOR_ADVERTISE_HOST` is the LAN IP |
| The install command errors out before downloading | Not elevated, or the token expired / was used | Use an elevated PowerShell; create a new install command |
| **Enrollment refused** | The reported address is outside scope, doesn't match the target record, or the TCP source is a different private address | The agent page shows the reason; fix the target record or scope, then create a new install command |
| Agent **stale** | VM off or asleep, or the path to Spoor broke | Check the VM; read `%ProgramData%\Spoor\logs\agent.log` |
| Steps **refused** | The command didn't match the agent's embedded templates (an older agent after a technique update, or tampering) | Reinstall the agent so it has the current allowlist |
| Clock-skew rejections in the log | Target clock more than 5 minutes off | `w32tm /resync /force` |
