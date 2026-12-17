# Architecture

Spoor v0.1 is one Python process in one container: a FastAPI app with a background scheduler
thread, a SQLite database on the `/data` volume, and two remote-execution channels.

```
                         ┌──────────────────────── spoor container ────────────────────────┐
 browser ── session ────▶│ web/routes.py (HTML+HTMX)   web/api.py (JSON)                   │
                         │        │                         │                              │
                         │        ▼                         ▼                              │
                         │   db.py (SQLite: settings, targets, campaigns, steps, sink_hits)│
                         │        ▲            ▲                         ▲                │
                         │        │            │                         │                │
 techniques/*.yaml ─▶ library.py ─▶ generator.py ─▶ scheduler.py ─▶ executors/{winrm,wmi} ─┼──▶ Windows targets
   (validated on load)     (pure, seeded)      (5 s tick,      scope.py re-check          │
                         │                      4 workers)                                 │
 targets ── HTTP ───────▶│ sink.py  /sink/beacon|stage|up|benign  (unauthenticated, rate-limited)
                         └─────────────────────────────────────────────────────────────────┘
```

## Modules

| Module | Responsibility |
|---|---|
| `config.py` | Environment settings; refuses to start without `SPOOR_ADMIN_PASSWORD` / `SPOOR_ADVERTISE_HOST` |
| `crypto.py` | Fernet `Vault` for target passwords; `Secret` wrapper that never prints its value |
| `scope.py` | CIDR allowlist + private-range enforcement; resolves hostnames and checks every address |
| `library.py` | Loads `techniques/*.yaml`; validates IDs, tactics, cleanup, URL rule, denylist |
| `generator.py` | `generate(library, settings, targets, seed) -> Plan`; deterministic per seed |
| `db.py` | Schema and queries (plain `sqlite3`, one shared connection behind a lock) |
| `scheduler.py` | Tick loop: housekeeping, continuous mode, dispatch; kill switch |
| `executors/` | `Executor` interface, `Result`, `FakeExecutor`; WinRM (pypsrp) and WMI (Impacket) |
| `preflight.py` | Per-host checks and the tailored fix-script generator |
| `answerkey.py` | Timeline build, reveal, JSON export, RFC 5424 syslog forward |
| `sink.py` | In-lab HTTP endpoints that stand in for C2 / staging / exfil servers |
| `web/` | Auth (Basic + same-origin check), HTML routes, JSON API, templates, static assets |

## Campaign lifecycle

1. **Generate.** "Run now", the API or continuous mode calls `Scheduler.create_campaign()`.
   The generator walks the kill chain (`execution → defense-evasion → discovery → persistence →
   credential-access → lateral-movement → command-and-control → collection → exfiltration`),
   flips a persona-weighted coin per phase, samples techniques (weights biased by difficulty),
   lays them out with jitter and occasional long pauses, expands beacons into repeats, picks a
   channel per technique (70% sticky), schedules cleanups after the linger time, and sprinkles
   benign noise. Placeholders (`@@name@@`, `@@hex@@`, `@@sink@@`) are filled here.
2. **Store.** Each step is a row with `due_at = created_at + offset`.
3. **Dispatch.** Every tick, due steps are claimed (`pending → dispatched`) and run on a worker
   pool: at most 4 at once, at most one per target. While paused, only cleanup is dispatched.
4. **Execute.** Before running, the target's host is **re-resolved and re-checked** against the
   scope guard; the executor connects to exactly the IP that passed. Executors never raise;
   errors become a `Result` status.
5. **Record.** Status, exit code, 2 KB of output, timestamps, channel, source IP and account.
6. **Close.** When no step is pending or dispatched, the campaign becomes `completed` (or
   `aborted` if the kill switch cancelled steps). Optional syslog forwarding fires on completion
   or on reveal.

### Step states

```
pending ──claim──▶ dispatched ──▶ done | failed | blocked | unreachable
   │                   │
   │ >30 min overdue   │ >10 min, no result
   ▼                   ▼
 skipped              lost            (attack/noise steps)

 kill switch: pending attack/noise ──▶ aborted; pending cleanup ──▶ due now
 cleanup: unreachable or lost ──▶ back to pending with backoff (1, 2, 4 ... 30 min), never skipped
```

`blocked` means the command ran into AV/EDR (detected from known block messages). It is valid
telemetry, shown as *attempted/blocked*, not a Spoor failure.

## Safety controls in code

| Rule | Where |
|---|---|
| No arbitrary commands | No route accepts command text; `RunRequest` forbids extra fields; commands only from `library.py` |
| Scope guard | `scope.check_host` in target add/edit, preflight, campaign creation and `Scheduler.execute_step` |
| Nothing leaves the lab | `library.check_command_safety` URL rule; `test_rendered_plans_only_reach_sink_or_invalid`; syslog destination must be private |
| No real harm | `library.DENYLIST_RE`; library tests |
| Safe defaults | `db.DEFAULT_SETTINGS` (`paused=True`, `allow_system_changes=False`, syslog off) |
| Cleanup guaranteed | Library requires `cleanup` when `modifies_system`; scheduler retries cleanup and runs it while paused; same channel as the change |
| Secrets | `crypto.Vault`, `crypto.Secret`, `Target.password_enc` excluded from `repr`; key file mode 0600 |
| UI auth | `web/session.py`: sign-in page, signed HttpOnly SameSite=Strict cookie (12 h, key derived from the data-volume key), revoked on sign-out, 5 failures/min/IP; `web/auth.py`: constant-time compare, HTTP Basic for `/api/*`, cross-origin POSTs refused |

## Threading model

- The **scheduler thread** ticks every `SPOOR_TICK_SECONDS` (5 s).
- A `ThreadPoolExecutor(4)` runs steps. Each executor call is additionally wrapped in a
  daemon-thread deadline (timeout + 15 s), so a hung DCOM call can't wedge a worker.
- The web app runs sync handlers in Starlette's threadpool. All DB access goes through one
  `sqlite3` connection guarded by an `RLock` (WAL mode on disk).

## Determinism

`generator.generate` uses only `random.Random(seed)`: no global `random`, no clock. Given the
same seed, settings, library and eligible targets, it returns an identical plan. Continuous-mode
*timing* uses a separate RNG and is intentionally not reproducible.

## Extension points (roadmap, not built)

- `executors.default_executors()` is the channel registry. *v0.2:* beachhead implant,
  SMB-service and remote-schtask channels.
- Every step has a `source` field (always `spoor` today). *v0.2:* the beachhead or pivot host
  a step runs from.
- `generator.generate` picks one target per campaign. *v0.2:* per-step targets for A→B→C pivots.
