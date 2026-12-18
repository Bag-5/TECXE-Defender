# Development guide

## Current status

The repository history contains the Phase 01-15 foundation. The local working tree contains implementation work for Phases 16-30: deterministic detections, investigations, optional AI analysis, controlled response execution, Linux collection, and release hardening. Preserve the existing local changes when continuing work. The tree remains uncommitted and undeployed.

The current automated checks use backend and agent test suites, frontend TypeScript/build checks, and offline Alembic SQL generation. Passing local checks do not establish production readiness, live Neon compatibility, a live OpenRouter call, or complete Windows service deployment.

Phases 31-80 are planned in [ROADMAP.md](ROADMAP.md). Phases 31-36 (Track A) are implemented locally: GitHub Actions CI with ruff and secret scanning, native start/health/systemd deployment, a staging runbook, an in-process `/metrics` endpoint, a job queue stored in the database (`services/jobs.py`), and an optional database-backed rate limiter. None of them adds an always-on service. Phases 37-58 (agent hardening, detection engineering, threat intel, vulnerabilities, sandbox) are implemented in the backend and agent; see the status table in ROADMAP.md. The dashboard does not have pages for them yet, so use the API directly (`/docs` lists every endpoint).

## Components

- `agent/`: Python endpoint agent. Shared lifecycle, event handling, local detection, SQLite outbox, response journaling, and HTTPS transport are separated from operating-system collectors. Windows and Linux adapters live under separate platform packages.
- `backend/`: FastAPI modular monolith. It owns authentication, authorization, database access/migrations, ingestion, detection, alerts, incidents, audit, investigation, and response approval records.
- `frontend/`: Next.js operator dashboard. It communicates with backend APIs and never connects directly to PostgreSQL/Neon.
- `contracts/`: versioned event, enrollment, and synchronization schemas. These are wire contracts, not database models.
- `docs/`: architecture, decisions, development, API, threat model, and operations documentation.

## Local development

Install each Python component in its own virtual environment using its `pyproject.toml` development extra. Install frontend dependencies from `frontend/package-lock.json` using `npm ci`. Copy `.env.example` to `.env` only for local development and provide values locally; `.env` is ignored by Git.

Configure `DATABASE_URL` only for the backend. Neon is a PostgreSQL host, not the app's auth layer: the backend alone holds the connection string and uses SQLAlchemy/Alembic. Do not put database credentials in `NEXT_PUBLIC_*`, agent configuration, source, logs, or fixtures. Tests must use isolated databases and synthetic endpoint data.

## Safety and phase boundaries

- Detection remains deterministic and usable without an AI provider.
- OpenRouter calls are optional, evidence-limited, and advisory. Provider behavior is tested with mocks; live provider access is not assumed.
- Phase 26 adds a separate constrained executor. It accepts only terminate-process and hash-verified quarantine actions, rechecks identity on the endpoint, leases actions for bounded time, journals results locally, and reports only bounded, whitelisted result fields.
- Phase 27 covers execution verification and retry handling: expiry, dispatch leases, idempotent result IDs, retry limits, and audit records.
- Phase 28 provides Linux process, network, and file collectors through the shared normalized event contract. Linux-specific code does not enter the Windows adapter.
- Phase 29 keeps multi-endpoint operations bounded through per-endpoint credentials, endpoint-scoped action leases, request limits, and dashboard filtering. Shared workers and distributed rate limiting remain deployment concerns.
- Phase 30 records release hardening requirements: migration review, type/test/build gates, secret checks, signed packaging and deployment validation. Production publication is not implied by local checks.
- Do not apply Alembic migrations to a hosted database until the target environment and backup/recovery expectations are confirmed. Offline SQL generation is safe for migration review.
- Do not commit or stage existing local changes wholesale. Inspect the file-level diff and stage only intended changes when preparing a commit.
