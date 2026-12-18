# TECXE-Defender endpoint agent

Python endpoint agent for the TECXE-Defender defensive security platform.
It collects **security-relevant metadata only**, evaluates deterministic local
heuristics, buffers normalized events in a durable SQLite outbox, and ships
them to the backend over authenticated HTTP(S).

It is **not spyware**: there is no keystroke logging, no screenshots, no
message/content capture, and no microphone/camera access. Command lines are
stored to evaluate detection rules and are bounded to 2048 characters; file
contents are never transmitted and files are only hashed (SHA-256) for
integrity change detection.

## Architecture

```text
platforms/windows/*  --(normalized envelopes)-->  EventQueue (SQLite outbox)
        |                                                |
        |  local heuristics (detection/process_rules)    v
        |                                         AgentRunner sync loop
        |                                                |
        +-- capabilities/status --> heartbeat loop --> AgentTransport (httpx)
                                                         |
                                                         v
                                               FastAPI backend /api/v1/agent/*
```

| Module | Responsibility |
| --- | --- |
| `config.py` | `AgentConfig` dataclass persisted as JSON, defaults, limits, credential helpers |
| `identity.py` | Device id (Windows `MachineGuid`, persistent random UUID fallback), hostname, OS info |
| `secure_store.py` | Credential protection via Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`, user scope, no UI); explicit `b64:` fallback when DPAPI is unavailable. No custom crypto |
| `logging_setup.py` | JSON-line logs to rotating `agent.log` (2 MB x 3 backups) and optional stdout; whitelisted fields only, never credentials or payloads |
| `queue.py` | Durable SQLite outbox (`queue.db`, WAL) with dedupe, retention, backoff |
| `transport.py` | `AgentTransport` over `httpx.Client` (connect 5 s, read 15 s); typed `TransportError` / `AuthError` |
| `detection/process_rules.py` | Pure deterministic process heuristics returning `indicators` + `suspicious` |
| `platforms/base.py` | `Collector` ABC, `build_event` / `make_envelope` envelope builder with schema validation |
| `platforms/windows/` | Windows collectors, pure parsers, `collectors(config)` factory |
| `runner.py` | `AgentRunner`: daemon collector/sync/heartbeat loops, `run_once()`, graceful stop |
| `cli.py` / `__main__.py` | `tecxe-agent` CLI and `python -m tecxe_agent` entry point |

Shared lifecycle, queue, transport, and detection code is OS-independent; only
`platforms/windows` touches Windows APIs. Linux collection is a separate
adapter under `platforms/linux` using psutil and bounded filesystem APIs; it
emits the same normalized envelopes and never imports Windows code.

## Install and run

Requires Python 3.11+ (developed and tested on Python 3.14, Windows).

```powershell
cd agent
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Enroll with a short-lived single-use token issued by an administrator
.\.venv\Scripts\python.exe -m tecxe_agent enroll --server http://127.0.0.1:8000 --token <TOKEN>

# Run one cycle (collection + heartbeat + sync), useful for verification
.\.venv\Scripts\python.exe -m tecxe_agent run --once

# Run continuously (Ctrl+C stops cleanly)
.\.venv\Scripts\python.exe -m tecxe_agent run

# Faster polling for local testing (multiplies all intervals)
.\.venv\Scripts\python.exe -m tecxe_agent run --interval-scale 0.25

# Inspect local state
.\.venv\Scripts\python.exe -m tecxe_agent status
.\.venv\Scripts\python.exe -m tecxe_agent queue
```

The console script `tecxe-agent` (installed into `.venv\Scripts`) is
equivalent to `python -m tecxe_agent`.

Run tests:

```powershell
.\.venv\Scripts\python.exe -m pytest
```

### CLI subcommands

| Command | Description |
| --- | --- |
| `enroll --server URL --token TOKEN [--config-dir DIR] [--insecure]` | Calls `POST /api/v1/agent/enroll`, protects and stores the returned credential, saves config. Never prints the credential |
| `run [--server URL] [--once] [--interval-scale F] [--config-dir DIR] [--console-log] [--log-level LEVEL]` | Starts collection, sync, and heartbeat loops (or a single cycle with `--once`) |
| `status [--config-dir DIR]` | Prints config path, server URL, masked endpoint id, enrollment state, and queue stats |
| `queue [--config-dir DIR]` | Prints queue statistics, pending count, and configured limits |

## Configuration and data files

Data directory precedence:

1. `--config-dir DIR` (CLI)
2. `TECXE_AGENT_DATA_DIR` environment variable
3. `%LOCALAPPDATA%\TECXE-Defender`

Files in the data directory:

| File | Purpose |
| --- | --- |
| `agent.json` | Configuration (`AgentConfig`). Authored with best-effort user-only permissions (`0600`) |
| `queue.db` (+ WAL) | SQLite outbox |
| `agent.log` (+ rotated backups) | JSON-line agent log |
| `device_id` | Fallback random device id when `MachineGuid` cannot be read |

Key configuration fields and defaults:

| Field | Default |
| --- | --- |
| `server_url` | `http://127.0.0.1:8000` |
| `process_interval_seconds` | `2.0` |
| `file_interval_seconds` | `5.0` |
| `network_interval_seconds` | `5.0` |
| `system_interval_seconds` | `15.0` |
| `heartbeat_interval_seconds` | `30.0` |
| `sync_interval_seconds` | `5.0` |
| `file_watch_paths` | `%TEMP%`, user Startup folder, `%SystemRoot%\System32\drivers\etc` |
| `queue_max_events` | `10000` |
| `queue_max_age_hours` | `72` |
| `queue_max_bytes` | `50000000` |
| `verify_tls` | `true` |

The credential is stored in `agent.json` as `credential_blob`: a `dpapi:`-prefixed
base64 DPAPI blob (user scope, `CRYPTPROTECT_UI_FORBIDDEN`) on Windows. If
DPAPI is unavailable a `b64:`-prefixed base64 value with a clear flag is used
so the weaker storage is distinguishable. The plaintext credential and the
`Authorization` header are never logged or printed.

## Collectors and capabilities

`platforms.windows.collectors(config)` returns:

| Collector name | Source | Events emitted (after baseline) | Capability / degradation |
| --- | --- | --- | --- |
| `processes` | `psutil.process_iter` keyed by `(pid, create_time)` | `process.started` (with indicators, suspicious, parent info), `process.stopped` | `degraded` if processes are inaccessible; per-process AccessDenied is skipped; first poll is baseline only |
| `files` | Polling snapshots of `file_watch_paths`; SHA-256, size, mtime; caps: 2000 entries/dir, depth 8, hash only files <= 50 MB | `file.created`, `file.modified`, `file.deleted` | `ok` / `degraded` (missing dir or truncation, per-directory detail in `capabilities()["directories"]`) / `unavailable` (none readable) |
| `network` | `psutil.net_connections(kind="inet")` + pid→process lookup | `network.connection_opened` (non-loopback ESTABLISHED/SYN_SENT), `network.port_listening` | `degraded` on `AccessDenied` / enumeration failure; baseline-first; closed keys pruned |
| `autoruns` | Registry `Run`/`RunOnce` under HKCU, HKLM, WOW6432Node | `system.autorun_added`, `system.autorun_removed` | `ok`; `degraded` on read failure; `unavailable` on non-Windows |
| `services` | `psutil.win_service_iter()` | `system.service_created`, `system.service_state_changed` | `ok` / `degraded` / `unavailable` if service API missing |
| `scheduled_tasks` | `schtasks /Query /FO CSV /V` (15 s timeout) | `system.scheduled_task_created` | `ok` / `degraded` on command failure; `unavailable` on non-Windows |
| `security_log` | `wevtutil qe Security` XML for 4624/4625/4720/4728/4732/4672, deduped by record id (last 2000) | `account.login_success`, `account.login_failed`, `account.created`, `account.added_to_group`, `account.privilege_activity` | `ok`; `unavailable` when access is denied (requires administrator); `degraded` on other failures or unparseable XML |
| `local_accounts` | `net user`, `net localgroup administrators` (15 s timeout) | `account.local_user_added`, `account.admin_group_changed` | `ok` / `degraded` (one query failed) / `unavailable` (both failed or non-Windows) |

Every collector is baseline-first: the first poll records current state
without emitting events, so starting the agent does not produce event storms
for pre-existing processes, files, connections, services, tasks, or accounts.

### Local process heuristics

`detection/process_rules.py` is pure and deterministic:

- `office_spawns_shell` — Office parent → `cmd`/`powershell`/`wscript`/`cscript`/`mshta`
- `script_engine_encoded_command` — `powershell`/`pwsh` with `-enc`/`-encodedcommand`/`-e <cmd>`/`-ec`
- `execution_from_temp_user_writable` — executable under `%TEMP%`, `%APPDATA%`, `Downloads`, `Users\Public`, `ProgramData`
- `living_off_land_binary` — `certutil`, `bitsadmin`, `mshta`, `regsvr32`, `wmic`, `rundll32`, `msbuild`, `installutil` with suspicious arguments
- `lolbin_download` — `certutil -urlcache`, `bitsadmin /transfer`, PowerShell `DownloadString`/`Invoke-WebRequest`/`iwr`
- `hidden_window_script` — script host with `-w hidden` / `-windowstyle hidden` / `/window:hidden`
- `uac_bypass_keywords` — `fodhelper`, `computerdefaults`, `sdclt`, `eventvwr` in command line

### Network indicators

- `non_standard_remote_port` — active outbound remote port not in 80/443/53/123/25/587/993/995/8080/8443
- `non_standard_listen_port` — LISTEN port not in common service ports (22/25/53/80/123/135/139/443/445/587/993/995/3389/8080/8443)
- `process_in_user_writable_path` — owning process executable under `%TEMP%`, `%APPDATA%`, `Downloads`, `Users\Public`, `ProgramData`

## Event envelope

`platforms/base.py:build_event(source, category, event_type, payload, occurred_at=None)`
produces the backend `EventIn` contract:

```json
{
  "event_id": "<uuid4>",
  "schema_version": "1.0",
  "source": "process|file|network|account|system|agent|detection",
  "category": "process|file|network|account|system|agent|detection",
  "event_type": "process.started",
  "occurred_at": "2026-01-01T00:00:00.000000+00:00",
  "payload": {}
}
```

`occurred_at` is always timezone-aware UTC. Payloads are validated to be a
JSON object of at most 16 KiB encoded; oversized payloads raise `ValueError`
instead of being silently truncated.

## Queue semantics

SQLite outbox `queue.db`, WAL journal mode, schema:

- `outbox(event_id TEXT PRIMARY KEY, envelope TEXT NOT NULL, created_at TEXT NOT NULL, occurred_at TEXT NOT NULL, attempts INTEGER DEFAULT 0, next_attempt_at REAL DEFAULT 0, last_error TEXT)`
- `meta(key, value)` stores `dropped_count`

Operations:

- `enqueue(envelope)` — `INSERT OR IGNORE` dedupe by `event_id`; events survive restarts. After insertion, retention is enforced: expired events (older than `max_age_hours` by `occurred_at`) are deleted, then oldest events are dropped until pending count ≤ `max_events` and encoded envelope bytes ≤ `max_bytes`. Every capacity drop increments persisted `dropped_count`, surfaced in every heartbeat as `queue_dropped` — loss is never silent.
- `fetch_batch(limit)` — up to `limit` events with `next_attempt_at <= now`, ordered by `occurred_at`, `created_at`, `event_id`.
- `ack(event_ids)` — deletes acknowledged events.
- `nack(event_ids, error, base_backoff_seconds)` — increments `attempts`, stores `last_error`, and sets `next_attempt_at = now + min(300 s, base * 2^(attempts-1) * jitter)` with jitter in `[0.5, 1.5)`.
- `prune()` — enforces age/count/byte limits, returns the number dropped.
- `stats()` — `{pending, dropped, oldest_age_seconds, db_bytes}`.

Sync behaviour (`AgentRunner.sync_once`):

- Batches of 200 (backend accepts 1–500).
- `accepted` and `duplicate` results are acked (removed). `rejected` events are removed, counted, and logged with `event_id`, reason, and `event_type` at WARNING.
- Events missing from the response are nacked for retry.
- `TransportError` (network, timeout, 5xx, 429) → nack the batch with exponential backoff (`Retry-After` respected as a floor, capped at 300 s) and retry on a later cycle.
- `AuthError` (401/403) → sets `auth_failed`, logs once, and stops sync and heartbeat attempts until re-enrollment.
- Delivery is at-least-once; the backend deduplicates by `(endpoint_id, event_id)`, so resending after a lost response is safe.

## Data minimization stance

- Only security-relevant metadata is collected: process identity/lineage/command line, file path/size/mtime/hash, socket endpoints/state, persistence entries, service state, account/security event metadata.
- No file contents, no keystrokes, no screenshots, no clipboard, no browser history, no message content.
- Logs are JSON lines with a strict allowlist of extra fields; payloads are never logged wholesale, and credentials/Authorization headers never appear in logs or CLI output (endpoint id is masked in `status`/`enroll` output).
- All network traffic goes outbound to the configured backend only; the agent accepts no inbound connections.

## Known limitations

- **Polling-based**: events are observed at poll boundaries; short-lived processes or files created and removed between polls may be missed. There is no ETW/kernel driver/minifilter yet.
- **Platform collectors**: Windows and Linux adapters are selected by the runner; unsupported OS-specific collectors report `unavailable` rather than fabricating telemetry.
- **Security event log requires administrator**: without elevation `wevtutil` access is denied and the `security_log` collector reports `unavailable` and is skipped (the agent keeps running).
- **Scheduled tasks**: `schtasks /Query /FO CSV /V` can take up to the 15 s timeout on machines with many tasks; it runs on the system interval. CSV column names are localized, so non-English Windows may yield empty schedule/status fields or fewer parsed fields (task name and command are still parsed where present).
- **Each poll is baseline-first**: restarting the agent re-baselines, so changes that happen while the agent is stopped are not emitted (the new state becomes the baseline).
- **File hashing**: files larger than 50 MB are tracked by size/mtime only (`sha256` omitted); directories are capped at 2000 entries per watch path.
- **DPAPI fallback**: on non-Windows or if DPAPI fails, the credential is base64-encoded (not encrypted) with an explicit `b64:` flag.
- **No service installation yet**: the agent runs as a console process; Windows service hosting, update/signing, and response execution come in later phases.
- **Queue disk-full**: SQLite write errors are logged and the event is skipped; there is no separate disk-full quarantine.
- **Secure deletion**: acked/deleted rows in SQLite WAL files may persist in free pages until vacuumed/checkpointed.
