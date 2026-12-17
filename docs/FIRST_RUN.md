# First run: end-to-end test

A numbered checklist for taking Spoor from `git clone` to a revealed answer key, verified
cleanup, a kill-switch test, a seed replay, and continuous mode. Allow about an hour.

> **For lab networks you own or are authorized to test. Spoor generates suspicious activity on
> purpose.**

This guide uses **agent mode** (the default). Doing it agentless instead? Follow the
[agentless variant](#agentless-variant) for steps 1, 3 and 4; everything else is the same.

## Prerequisites

- [ ] A **Docker host on the lab network** (a small Linux VM is fine) with Docker Engine and the
      Compose plugin. The target must be able to reach it on **TCP 8000**.
- [ ] **One Windows 10/11 or Server VM you own**, **snapshotted first**, with telemetry already
      flowing to your SIEM (Sysmon + Elastic Agent/Defend, Wazuh, or Splunk UF).
      See the logging checklist in [TARGET_SETUP.md](TARGET_SETUP.md#logging-checklist).
- [ ] **EDR in detect-only / audit mode** is recommended for the first run. Prevent mode works,
      but some steps will show as *attempted/blocked*.

Throughout this guide, `192.168.56.2` is the Docker host and `192.168.56.10` is the target.
Substitute your own addresses.

## Steps

### 1. Turn on logging on the target (recommended)

In an **elevated** PowerShell on the target, turn on script-block logging and command-line
process auditing:

```powershell
New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Set-ItemProperty -Name EnableScriptBlockLogging -Value 1
```

```powershell
auditpol /set /subcategory:"Process Creation" /success:enable
```

```powershell
New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Set-ItemProperty -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
```

Preflight reports what's on and what's missing, so you can also skip this and fix what it flags.

### 2. Start Spoor on the Docker host

```bash
git clone https://github.com/arhodges20/Spoor.git spoor
```

```bash
cd spoor && cp .env.example .env
```

Edit `.env` and set:

- `SPOOR_ADMIN_PASSWORD`: a long password for the web UI (user `admin`)
- `SPOOR_ADVERTISE_HOST`: the Docker host's **lab** IP. The agent and the sink techniques use
  this address, so it must be one the target can reach (not `127.0.0.1`; on Docker Desktop, the
  Windows machine's LAN IP).
- optionally `TZ` (e.g. `America/Phoenix`) so active hours use your local time

```bash
docker compose up -d --build
```

```bash
docker compose ps
```

The container should show `(healthy)` within ~30 seconds. If it exits, run
`docker compose logs` — a missing `SPOOR_ADMIN_PASSWORD` or `SPOOR_ADVERTISE_HOST` is reported
there.

### 3. Define scope and add the target

Browse to `http://192.168.56.2:8000` and sign in as `admin`. You land on the Dashboard, whose
**Get started** card lists what's left. Follow it, or press **Guided setup** for the same steps
as a wizard (every step can be skipped and revisited).

1. **Scope**: your lab CIDR, e.g. `192.168.56.0/24`. (Public ranges are refused.)
2. **Target**: leave **How Spoor reaches it** on **Agent**, host `192.168.56.10`, and keep
   **Agent runs as** on **spoor-agent** (recommended). Press **Add target**.

### 4. Install the agent

Spoor shows a one-line install command. Copy it (the copy button) and paste it into an
**elevated** Windows PowerShell on the target. It's valid for **one hour** and works **once**.

The installer prints what it creates: `%ProgramData%\Spoor\`, the scheduled task `\Spoor Agent`
and the local account `spoor-agent` (a lab admin, denied interactive and RDP logon, whose
password lives only in Task Scheduler). These are **known Spoor infrastructure**, not campaign
activity; see [TARGET_SETUP.md](TARGET_SETUP.md#known-spoor-infrastructure).

**Agent enrolled** means the server accepted the single-use token. Installation is still
unconfirmed. **Agent connected** means Spoor received a first authenticated report and
contact is recent. It does not verify Windows task registration. A stale agent cannot count
as ready even if the last saved preflight passed.

#### If setup stops after enrollment

Keep the lab paused. Record the error ID and installer line number. Do not share the install
command, token, or agent configuration. A failed setup can leave files and a machine-protected
secret in `%ProgramData%\Spoor`. The token stays consumed. A remote uninstall request
cannot clean up a machine that never contacts the server again.

For a disposable VM, restore a known clean snapshot. Otherwise review the local artifacts
listed in [Uninstall the agent](#13-uninstall-the-agent) against the pre-install state.
Preserve any pre-existing accounts and files. Check for pending cleanup before retiring
a stale target record. Removing the server record revokes that identity but does not
remove local files. Verify both sides separately.

### 5. Choose first-test settings

In **Settings → Campaign content** (or the guided setup's settings step):

| Setting | Value |
|---|---|
| Difficulty | **Easy (loud)** |
| Noise | **Low** |
| Linger before cleanup | **5** min |
| Persona | **commodity-loader** |
| Tactics | all on |
| Allow system changes | **on** (so you see persistence) |
| Channels | WinRM and WMI (agentless targets only; agent targets always use `agent`) |

Click **Finish setup**. Spoor stays **paused**: nothing starts on its own, but **Run campaign
now** works while paused. (Pause holds campaigns that are already running; cleanup always runs.)

### 6. Run a campaign

On the dashboard, leave the seed empty and click **Run campaign now**. **Write down the seed**
shown in the confirmation banner (also on the campaign page). Watch progress on the dashboard;
a commodity-loader campaign takes roughly 5–15 minutes plus the 5-minute linger before cleanup.

### 7. Hunt before revealing

Search your SIEM for the campaign window. Suggested pivots:

- Process creations whose parent is **`powershell.exe` running `%ProgramData%\Spoor\agent.ps1`**
  (Sysmon 1 / Security 4688). The agent itself is known infrastructure: hunt what it
  *launched*. (Agentless: parents **`wsmprovhost.exe`**, **`winrshost.exe`** or
  **`WmiPrvSE.exe`**, and **logons 4624 type 3 / 4672** from the Docker host IP.)
- Activity under the **`spoor-agent`** account. Nothing logs in over the network in agent mode.
- **Encoded PowerShell**: `-EncodedCommand` in command lines, and script-block events **4104**.
- **New scheduled tasks**: Security 4698, or Sysmon 1 for `schtasks.exe /create`.
- **Run-key writes**: Sysmon 13 under `...\CurrentVersion\Run`.
- **Startup folder** file creation: Sysmon 11 for `*.bat` under `...\Start Menu\Programs\Startup`.
- **HTTP to the Docker host** on `/sink/beacon/...`, `/sink/stage/...`, `/sink/up/...`
  (Sysmon 3 network connections, proxy/firewall logs), including an old IE user agent.
- **DNS lookups for `*.invalid`** (Sysmon 22).
- **Files in `%TEMP%`**: hidden `.dat` files, a timestomped `.log`, a folder of `doc*.txt` and a
  `.zip` produced by `Compress-Archive`.
- Agentless WMI only: output files written to `C:\Windows\__<timestamp>` (`ADMIN$`).

Ignore the agent's regular polls to `/agent/v1/poll` on the Docker host: they are setup traffic.
Note what you find and the order you think it happened in.

### 8. Reveal and compare

Open the campaign (**Campaigns → #id**) and press **Reveal answer key**. Compare each row
(time, tactic, ATT&CK ID, mode and channel, account, command as run, status) with your notes. If
the target couldn't reach the sink, the key notes which sink techniques were swapped for
offline variants or skipped. For each
miss, ask: *was the log source missing, filtered, or did the noise hide it?* Click a row's
command to see the decoded command, output and any sink hits. **Export JSON** saves the key.

### 9. Verify cleanup

After the linger time, the cleanup rows should be `done`. Confirm on the target. Use the names
from the revealed answer key's commands (e.g. `updateSync42`).

Scheduled task (elevated PowerShell on the target; expect no output):

```powershell
Get-ScheduledTask | Where-Object { $_.Actions.Arguments -like '*echo spoor*' }
```

Run key, Startup folder and `%TEMP%` artifacts live in **spoor-agent's** profile. Check them
from an elevated PowerShell (expect no output from each line):

```powershell
$sid = (Get-LocalUser spoor-agent).SID.Value
$dir = (Get-CimInstance Win32_UserProfile | Where-Object SID -eq $sid).LocalPath
Get-ItemProperty "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run" | Out-String -Stream | Select-String 'spoor'
Get-ChildItem "$dir\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -Filter *.bat | Select-String 'spoor' -List
Get-ChildItem "$dir\AppData\Local\Temp" -Force | Where-Object { $_.Name -match '^(update|onedrive|edge|office|teams|adobe|java|chrome|defender|win|system|telemetry|cache|host|intel|nvidia)[A-Za-z]+\d\d(\.dat|\.log|\.zip|\.bin)?$' }
```

(The `HKEY_USERS` line needs the agent running, which loads that hive. With **SYSTEM** as the
run-as account, use `S-1-5-18` and `C:\Windows\Temp` instead.)

**Agentless:** the artifacts are in **spoor-svc's** profile; check them as that user:

```powershell
Invoke-Command -ComputerName localhost -Credential (Get-Credential .\spoor-svc) -ScriptBlock {
  Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' | Out-String -Stream | Select-String 'spoor'
  Get-ChildItem ([Environment]::GetFolderPath('Startup')) -Filter *.bat | Select-String 'spoor' -List
  Get-ChildItem $env:TEMP -Force | Where-Object { $_.Name -match '^(update|onedrive|edge|office|teams|adobe|java|chrome|defender|win|system|telemetry|cache|host|intel|nvidia)[A-Za-z]+\d\d(\.dat|\.log|\.zip|\.bin)?$' }
}
```

Steps that ran over WMI may resolve `%TEMP%` to `C:\Windows\Temp`; check there too (elevated):

```powershell
Get-ChildItem C:\Windows\Temp -Force | Where-Object { $_.LastWriteTime -gt (Get-Date).AddHours(-2) }
```

### 10. Test the kill switch

Click **Run campaign now** again. Once one or two steps are `done`, press **Kill switch**
(dashboard) and confirm. Expected:

- status flips to **Paused**,
- every pending attack/noise step becomes **aborted**,
- cleanup steps run **immediately** (not after the linger time) and finish `done`,
- the campaign ends as **aborted**.

Re-run the step 9 checks.

### 11. Replay a seed

Click **Run campaign now** with the **seed from step 6** and the **same settings**. After it
finishes (or straight away; the plan is fixed when the campaign is created), reveal both answer
keys: the techniques, order, channels and relative timing should match. Only the wall-clock
times and outcomes differ. Spoor uses the target from the original plan as long as the set of
eligible targets is unchanged.

### 12. Switch to continuous mode

In **Settings**: frequency **45** min, active hours **8** to **22**; save. Then press
**Start continuous mode** on the dashboard. The first campaign starts 1–5 minutes later, and
each next one ~22–68 minutes after the previous (±50% jitter), only inside active hours and
never overlapping. Pick your difficulty/noise/persona (or `random`) and let it run. Hunt
daily; reveal when you're done.

### 13. Uninstall the agent

When you're finished, **Targets → ⋯ → Uninstall agent** and confirm. Spoor cancels the target's
pending attack steps and runs its pending cleanup first; at the next check-in the agent removes
the `\Spoor Agent` task, `%ProgramData%\Spoor` and the `spoor-agent` account. Confirm on the
target (expect no output and `False`):

```powershell
Get-ScheduledTask -TaskPath '\' -TaskName 'Spoor Agent*' -ErrorAction SilentlyContinue
Get-LocalUser spoor-agent -ErrorAction SilentlyContinue
Test-Path "$env:ProgramData\Spoor"
```

If Spoor is gone, run `scripts\Uninstall-SpoorAgent.ps1` on the target in an elevated
PowerShell instead. An agent that can't reach Spoor for 7 days also removes itself.

## Agentless variant

Use these instead of steps 1, 3 and 4, then continue at step 5. The target needs inbound
**TCP 5985, 135, 445** and the RPC dynamic range from the Docker host, and a lab-only local admin
account.

**1. Prepare the target.** Copy `scripts/Enable-SpoorTarget.ps1` to the target and, in an
**elevated** PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Enable-SpoorTarget.ps1 -SpoorHost 192.168.56.2 -CreateUser spoor-svc -EnableLogging
```

(Already have an account? Use `-LocalAccount` instead of `-CreateUser`, or neither for a domain
account.) The script enables WinRM (HTTP 5985, NTLM; Basic/unencrypted stay off), opens the
firewall **for the Spoor host IP only** (5985, RPC 135 + dynamic, SMB 445), sets
`LocalAccountTokenFilterPolicy=1` for local accounts, turns on script-block logging and
command-line process auditing, and prints every change it made.

**3. Add the target.** Choose **Agentless**, host `192.168.56.10`, username `spoor-svc`, its
password, domain blank for a local account.

**4. Run preflight.** Press **Run preflight** (it can take up to a minute). It draws the path from
Spoor to the target hop by hop and names the blocked one; fix anything marked **✗** with the
copy-paste snippets (or **Fix script** for the target-side parts), then **Re-check** until there
are no ✗.

## Troubleshooting

Start with the target's **preflight** panel or, from the Docker host,
`docker compose exec spoor spoor doctor 192.168.56.10` (add `--user 'spoor-svc'` for an
agentless login test). Both name the blocked hop and print fixes. Details:
[Troubleshooting with preflight](TARGET_SETUP.md#troubleshooting-with-preflight).

| Symptom | Likely cause | Fix |
|---|---|---|
| Agent stuck on **Waiting for check-in…** | Target can't reach Spoor on TCP 8000 | On the target: `Test-NetConnection 192.168.56.2 -Port 8000`. Allow inbound 8000 on the Docker host (Docker Desktop on Windows needs a Windows Firewall rule); check `SPOOR_ADVERTISE_HOST` |
| **Enrollment refused** | Reported address outside scope / doesn't match the target, or a different private source IP | The agent page says which; fix it and create a new install command |
| Agent **stale** | VM off/asleep or the path to Spoor broke | Check the VM; read `%ProgramData%\Spoor\logs\agent.log` |
| Steps **refused** | Command didn't match the agent's embedded templates (older agent after a technique update) | Reinstall the agent |
| WinRM **401** in preflight | Wrong user/password/domain, or a local admin without a full remote token | Re-enter credentials (blank domain for local accounts); run `Enable-SpoorTarget.ps1 -LocalAccount` (sets `LocalAccountTokenFilterPolicy=1`) |
| WinRM **timeout** / TCP 5985 ✗ | Listener not running or firewall | `Enable-PSRemoting -Force -SkipNetworkProfileCheck`; check the `Spoor WinRM` firewall rule allows the Docker host IP; `Test-NetConnection 192.168.56.10 -Port 5985` from another box |
| WMI **`rpc_s_access_denied`** | DCOM/UAC remote restrictions | Account must be local admin; set `LocalAccountTokenFilterPolicy=1`; check RPC firewall rules (`Spoor RPC *`) |
| **ADMIN$ access denied** | Admin shares disabled or UAC filtering | `AutoShareWks=1` and restart `LanmanServer` (fix script), `LocalAccountTokenFilterPolicy=1` |
| Steps show **attempted/blocked** | EDR/AMSI in prevent mode | Expected. That's real telemetry. Switch to detect-only for full coverage |
| **Clock skew** warning | Target or Docker host clock drift | `w32tm /resync /force` on the target; check NTP on the Docker host |
| Steps `done` but **no telemetry in SIEM** | Agent/logging config, not Spoor | Check the agent ships Sysmon, PowerShell/Operational and Security; check 4104/4688 policy (preflight shows it) |
| Steps **skipped** | Spoor was paused or busy for >30 min past their due time | Expected after pausing a running campaign; start a new one |
| Steps **unreachable** | Host down, firewall, or 90 s timeout | Re-run preflight. Cleanup steps retry automatically with backoff |
| "No eligible target" | No target with a ✓/⚠ preflight inside scope (agent targets also need a connected, non-stale agent) | Run preflight; check Settings → Scope; check the agent |
| "No technique qualifies" | Tactics/channels too narrow, or only host-changing techniques enabled with system changes off | Enable more tactics or turn on *Allow system changes* |

## Rollback

**Agent:** uninstall it from Spoor (step 13), or run `scripts\Uninstall-SpoorAgent.ps1` elevated
on the target.

**Agentless:** on the target, elevated:

```powershell
.\Disable-SpoorTarget.ps1 -RemoveUser
```

This removes the `Spoor` firewall rules, restores the token policy and logging settings to their
pre-Spoor values, disables WinRM if it wasn't running before, and deletes the account the enable
script created. Or simply **revert the VM snapshot**.

On the Docker host, `docker compose down` stops Spoor; add `-v` to also delete its data
(campaign history, encrypted credentials and the secret key).
