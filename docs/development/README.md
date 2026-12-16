# TECXE-Defender development setup

## Scope

This repository is a modular monorepo. Phase 02 establishes its layout and development conventions. Phase 03 adds the running FastAPI backend foundation (`backend/`, see `backend/README.md` for run/test commands). The agent, frontend, database schema, and deployment stack are not implemented yet; those are introduced in their assigned phases.

## Components

- `agent/`: endpoint agent. Shared lifecycle, event handling, local detection, SQLite outbox, and HTTPS transport belong in shared modules. Operating-system collection belongs in `platforms/windows` or, later, `platforms/linux`.
- `backend/`: FastAPI service and PostgreSQL persistence. The backend is the only component that connects to PostgreSQL/Neon.
- `frontend/`: Next.js operator dashboard. It communicates with backend APIs; it never connects directly to PostgreSQL or Neon.
- `contracts/`: versioned event, enrollment, and synchronization schemas. These are wire contracts, not shared database models.
- `docs/`: architecture, decisions, threat model, development, API, and operations documentation.

## Local configuration and secrets

Copy `.env.example` to `.env` for local backend development when the backend is introduced. Keep `.env` untracked. Use a Neon connection string only in the backend environment; enable TLS and use the least-privileged database role available. Never put credentials in frontend variables prefixed with `NEXT_PUBLIC_`, agent configuration checked into Git, logs, or test fixtures. Do not use production credentials or real endpoint telemetry in development.

The agent will use its own protected device credential store; it must not read the backend's database or administrator secrets. Local agent data belongs in an operating-system-appropriate data directory, not in the source tree.

## Development order

Follow the 30-phase sequence in the root README. Phase 03 establishes the backend foundation (`backend/`, complete), Phase 04 adds PostgreSQL/SQLAlchemy/Alembic, Phase 05 establishes the frontend, and Phases 08–11 build the agent foundation and reliable communication. Directories not yet covered by a completed phase are placeholders, not implemented product functionality.

## Neon and database access

Neon is a PostgreSQL hosting option, not an application authentication layer. The FastAPI backend owns the database connection, migrations, authorization checks, and data access. The endpoint agent and browser must never receive a Neon connection string. Use Alembic migrations and separate development and production databases/roles when provisioning them.
