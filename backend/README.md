# Backend

FastAPI modular monolith for TECXE-Defender. The backend owns authentication, authorization, PostgreSQL/Neon access, migrations, event ingestion, alerts, incidents, audit, and later investigation/response modules. Agents and browsers never connect directly to the database.

## Status

- Phase 03 (Backend Foundation) implemented: application factory, environment configuration, structured JSON logging, request-ID context, consistent error envelope, health endpoints, automated tests.
- Database, auth, ingestion, and detection modules are not implemented yet (Phases 04, 06, 10+).

## Layout

```text
backend/
  pyproject.toml
  alembic/               # reserved for Phase 04 migrations
  src/tecxe_api/
    main.py              # create_app() factory + `app` ASGI entry point
    core/
      config.py          # Settings (pydantic-settings), env/.env driven
      logging.py         # JSON formatter, request_id ContextVar, configure_logging()
      errors.py          # AppError hierarchy + exception handlers
      middleware.py      # pure-ASGI RequestContextMiddleware (X-Request-ID + access log)
    api/
      router.py          # top-level router aggregation
      routes/health.py   # /health/live, /health/ready
    schemas/health.py    # Pydantic response models
  tests/                 # pytest + FastAPI TestClient
```

## Run locally

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m uvicorn tecxe_api.main:app --host 127.0.0.1 --port 8000
```

Copy the repository `.env.example` to the repository root `.env` to override defaults (`APP_ENV`, `APP_NAME`, `API_HOST`, `API_PORT`, `LOG_LEVEL`). `.env` is untracked.

## Test

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
```

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health/live` | Liveness: process answers. Always 200 while running. |
| GET | `/health/ready` | Readiness: dependency checks. Returns 503 with `status: "degraded"` when a required check fails. The `database` check reports `not_configured` until Phase 04. |
| GET | `/docs`, `/redoc`, `/openapi.json` | Interactive docs; disabled when `APP_ENV=production`. |

Health paths are unversioned infrastructure endpoints. Product APIs will be mounted under `/api/v1`.

## Conventions

- Every response carries `X-Request-ID`. A valid inbound ID (`[A-Za-z0-9._-]{8,64}`) is preserved; anything else is replaced with a fresh UUID hex. The ID is attached to every log line emitted during the request.
- Logs are single-line JSON on stdout: `ts`, `level`, `logger`, `message`, plus whitelisted fields (`event`, `request_id`, `method`, `path`, `status_code`, `duration_ms`, `client_ip`) and `exc_info` for errors. Unlisted `extra` keys are dropped so secrets cannot leak through logging.
- Access logging is done by `RequestContextMiddleware` (`tecxe.access`); uvicorn's plain access logger is disabled to avoid duplicate lines. Query strings are never logged.
- Error responses share one envelope:
  `{"error": {"code": "...", "message": "...", "request_id": "...", "details": ...}}`
  Validation errors return 422 with field path and reason only — submitted values are never echoed. Unhandled exceptions return a generic 500 and are logged with traceback server-side.
- Raise `AppError` subclasses (`BadRequestError`, `NotFoundError`, `ConflictError`, `ServiceUnavailableError`) from route/service code; handlers convert them to the envelope.

## Known limitations (Phase 03)

- No authentication, rate limiting, CORS policy, or database yet — added in their assigned phases.
- `/health/ready` has no live dependency to probe; the `not_configured` database check is replaced in Phase 04.
- `APP_SECRET_KEY` is parsed and masked but not used until Phase 06 (session/token signing).
