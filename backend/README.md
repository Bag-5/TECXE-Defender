# Backend

FastAPI modular monolith for TECXE-Defender. The backend owns user authentication and RBAC, endpoint enrollment and authentication, PostgreSQL/Neon access, migrations, event ingestion, deterministic detection, alerts, incidents, investigations, AI-provider requests, audit records, and response approval workflows. Agents and browsers never connect directly to PostgreSQL.

## Implementation status

- Phases 03–07: backend, database models/migrations, frontend integration points, authentication/RBAC, endpoint model.
- Phases 09–10: single-use endpoint enrollment, revocable per-device credentials, health and idempotent event ingestion.
- Phases 16–18: deterministic rules, alert workflow, incident management, and audit trails.
- Phases 19–23: optional OpenRouter integration, evidence-bundle analysis, deterministic event correlation/timelines, and investigation reports.
- Phases 24-27: typed response action catalog, approval policies, endpoint-scoped leases, constrained dispatch, bounded result reporting, local verification, expiry and audit. The executor supports only process termination with an exact process identity and hash-verified file quarantine; it never accepts arbitrary commands.

The Phase 16–25 work is currently uncommitted in the local working tree. Automated tests use isolated SQLite databases and mocked AI-provider responses. A live Neon migration and a live OpenRouter call have not been verified.

## Layout

```text
backend/
  alembic/                     # PostgreSQL schema migrations
  src/tecxe_api/
    api/routes/                # health, auth, users, enrollment, agent, alerts, incidents, response
    core/                      # settings, security, logging, middleware, errors, rate limits
    db/                        # SQLAlchemy engine and base types
    detection/                 # deterministic detection rules
    models/                    # SQLAlchemy models
    schemas/                   # request/response validation
    services/                  # audit, detection, AI, investigation, response logic
  tests/
```

## Run locally

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m uvicorn tecxe_api.main:app --host 127.0.0.1 --port 8000
```

Set `DATABASE_URL` for a development PostgreSQL/Neon database when exercising database-backed operation. Never use production credentials in local development. The database URL is backend-only; do not expose it through frontend environment variables or to the endpoint agent. OpenRouter is optional and must be configured only in the backend environment. AI is not required for detection or response authorization.

## Test

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
```

Tests use isolated in-memory SQLite and mocked provider responses. Alembic SQL can be reviewed without applying migrations using `alembic upgrade head --sql`; a live migration must only target the intended development database.

## API areas

Product APIs are mounted under `/api/v1`. They include administrator login and user management, endpoint enrollment and agent event/heartbeat routes, endpoint/event/overview reads, audit logs, detection and alert workflows, incident notes and timelines, report generation/export, optional AI analysis, and typed response action/policy/approval routes. Health endpoints are `/health/live` and `/health/ready`.

Interactive API documentation is disabled when `APP_ENV=production`.

## Important boundaries

- Device identity is derived from the registered device credential, not from a body-supplied endpoint ID.
- Event ingestion is at-least-once and idempotent by `(endpoint_id, event_id)`.
- Deterministic detections run independently of AI. AI findings are advisory and recorded separately.
- Response routes accept only catalogued action types and validated parameters. Level 2 actions require an administrator approval record; Level 3 actions remain manual-only.
- An `approved` record is not proof of execution. No endpoint executor exists in this phase.
- Rate limiting is in-process and is not sufficient for horizontally scaled production deployment.
