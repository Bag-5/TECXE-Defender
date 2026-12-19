<div align="center">

# TECXE-Defender

**AI-Assisted Autonomous Defensive Security Platform — Endpoint Detection & Response for Windows**

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Next.js](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Status](https://img.shields.io/badge/Phases%2001--80-Implemented-2EA043)](docs/development/ROADMAP.md)

Detect. Investigate. Respond. Protect.

</div>

---

## Overview

TECXE-Defender is a modular defensive security platform that monitors Windows endpoints, collects security-relevant telemetry, performs deterministic local and central detection, and surfaces everything through a centralised operations dashboard.

It is built as a real security product, not a demo:

- **Detection works without AI.** Deterministic rules and heuristics are authoritative; AI is optional and never a security control.
- **Offline-first endpoints.** Monitoring continues during server outages; telemetry persists locally and syncs when connectivity returns.
- **Auditable by design.** Enrollment, authentication, administrative changes, and (later) response actions are recorded.
- **Least privilege and secure defaults.** Short-lived JWTs, single-use enrollment tokens, revocable per-device credentials, bounded inputs, sanitized errors.
- **Data minimisation.** Security metadata only — no keystroke logging, screenshots, message content, or spyware behaviour.
- **Verified, never assumed.** Response verification is a first-class later-phase requirement.

### Components

| Component | Responsibility |
|---|---|
| **Endpoint Agent** | Lightweight Windows agent that collects process, file, network, account and system telemetry, evaluates local heuristics, buffers events in a durable SQLite outbox, and ships them over authenticated HTTPS. |
| **Backend** | FastAPI modular monolith owning authentication, RBAC, endpoint enrollment, idempotent event ingestion, PostgreSQL persistence via Alembic, audit logging, and the dashboard API. |
| **Dashboard** | Next.js + TypeScript security operations interface for endpoint visibility, event review, and administration. |

---

## Screenshots

Captured from a live local run (analyst account) against the seeded development database. Demo seed data is small — 3 endpoints, 8 events, 1 alert, 1 incident — so several panels are intentionally empty until an agent reports fresh telemetry.

| Overview | Hunting |
|---|---|
| ![Overview dashboard](docs/screenshots/overview.png) | ![Threat hunting](docs/screenshots/hunting.png) |

| Enterprise | AI Ops |
|---|---|
| ![Enterprise dashboards](docs/screenshots/enterprise.png) | ![AI operations](docs/screenshots/ai-ops.png) |

| Live response console |
|---|
| ![Live response console](docs/screenshots/console.png) |

### Built for three roles

Everyone signs in to the same platform, but each role gets only the tools it is allowed to use — the sidebar, tabs and action buttons adapt, and the backend enforces the same rules independently.

| Role | Screenshot | What they do |
|---|---|---|
| **Administrator** | ![Admin users](docs/screenshots/roles/admin-users.png) | Manages people and computers, approves dangerous actions, configures integrations, verifies the audit chain. |
| **Analyst** | ![Analyst hunting](docs/screenshots/roles/analyst-hunting-results.png) | Triages warnings, investigates cases, hunts, proposes responses, requests evidence. |
| **Viewer** | ![Viewer integrations](docs/screenshots/roles/viewer-apikeys-denied.png) | Read-only oversight for auditors and executives; write controls and admin tabs are hidden. |

The in-app **Guide** page explains the system in plain English, including what each role can and cannot do:

![Guide](docs/screenshots/roles/guide.png)

### Built-in help assistant

A floating chat widget (bottom-right of every page) explains the platform in plain English for non-experts: what a page does, what a warning means, and what to do next. It knows the current page and the signed-in role, and its answers are advisory only. The backend uses `google/gemma-3-4b-it` as the primary model and falls back to `meta-llama/llama-3.1-8b-instruct` when the primary fails; both are configurable with `CHAT_PRIMARY_MODEL` / `CHAT_FALLBACK_MODEL`.

![Help assistant](docs/screenshots/chat-widget.png)

---

## Architecture

```mermaid
flowchart TD
    subgraph Endpoint["Windows Endpoint"]
        C["Collectors<br/>process · file · network · account · system"] --> Q["SQLite Outbox<br/>durable · idempotent · bounded"]
        Q --> L["Local Heuristics"]
        Q --> T["Agent Transport<br/>HTTPS + device credential"]
    end

    T -->|"Bearer device credential"| API

    subgraph Central["Central Platform"]
        API["FastAPI API<br/>auth · RBAC · rate limiting · validation"] --> ING["Idempotent Event Ingest"]
        ING --> DB[("PostgreSQL / Neon")]
        API --> DB
    end

    DB --> DASH["Next.js SOC Dashboard"]
    DB -.->|"optional, advisory"| AI["AI Investigation"]
    DB -.->|"Phases 24–25: approval records only"| RESP["Response Policy & Approval"]
```

```text
┌──────────────────────────── Windows Endpoint ────────────────────────────┐
│  OS Collectors (psutil / winreg / schtasks / wevtutil)                   │
│        │ normalized EventEnvelope { uuid, source, category, type, ts }   │
│        ▼                                                                 │
│  Local heuristics ──► SQLite outbox (dedupe, retry, retention)           │
│        │                                                                 │
│        ▼  authenticated HTTPS, batched, at-least-once                    │
└────────┼─────────────────────────────────────────────────────────────────┘
         ▼
┌──────────────────────────── FastAPI Backend ─────────────────────────────┐
│  Validate → authorize endpoint credential → insert ON CONFLICT DO NOTHING│
│  PostgreSQL (Neon) via SQLAlchemy + Alembic                              │
│  Audit log · health checks · structured JSON logs · request IDs          │
└────────┬─────────────────────────────────────────────────────────────────┘
         ▼  Bearer JWT (role-scoped)
┌──────────────────────────── Next.js Dashboard ───────────────────────────┐
│  Overview · Endpoints · Events · Settings/Admin (more in later phases)   │
└──────────────────────────────────────────────────────────────────────────┘
```

Key system boundaries and decisions live in [`docs/architecture/overview.md`](docs/architecture/overview.md) and [`docs/architecture/decisions/`](docs/architecture/decisions/README.md).

---

## Technology Stack

| Layer | Technology |
|---|---|
| Backend API | Python, FastAPI, Pydantic v2, Uvicorn |
| Database | PostgreSQL (Neon hosted) · SQLAlchemy 2.0 · Alembic |
| Authentication | PBKDF2-HMAC-SHA256 passwords · HS256 JWT access tokens · RBAC |
| Endpoint Agent | Python, `psutil`, `httpx`, SQLite outbox, Windows DPAPI credential protection |
| Dashboard | Next.js (App Router), TypeScript, hand-written CSS |
| Testing | pytest, FastAPI TestClient, `httpx.MockTransport` |
| AI investigation | OpenRouter — optional, evidence-grounded, never authoritative |
| Deployment (later phase) | Vercel (frontend), persistent Python hosting (backend) |

Dependencies are added only when a phase requires them.

---

## Repository Structure

```text
TECXE-Defender/
├── agent/                      # Windows endpoint agent (Python)
│   ├── src/tecxe_agent/
│   │   ├── cli.py              # enroll · run · status · queue
│   │   ├── config.py           # JSON config in per-user data directory
│   │   ├── identity.py         # stable device identity
│   │   ├── secure_store.py     # DPAPI-protected credential storage
│   │   ├── queue.py            # SQLite durable outbox
│   │   ├── transport.py        # authenticated HTTPS client
│   │   ├── runner.py           # collection / sync / heartbeat lifecycles
│   │   ├── detection/          # local deterministic heuristics
│   │   └── platforms/windows/  # process, file, network, user/system collectors
│   └── tests/
├── backend/                    # FastAPI backend (Python)
│   ├── alembic/                # database migrations
│   ├── src/tecxe_api/
│   │   ├── main.py             # create_app() factory
│   │   ├── cli.py              # create-admin / create-user
│   │   ├── core/               # config, logging, errors, security, middleware, rate limiting
│   │   ├── db/                 # engine, sessions, declarative base
│   │   ├── models/             # users, endpoints, credentials, events, audit
│   │   ├── schemas/            # Pydantic request/response contracts
│   │   ├── services/           # audit trail helpers
│   │   └── api/                # dependencies + v1 routes
│   └── tests/
├── frontend/                   # Next.js + TypeScript dashboard
│   └── src/                    # App Router pages, API client, auth context, styles
├── contracts/                  # versioned cross-component wire contracts
├── docs/                       # architecture, decisions, development guides
├── deployment/                 # deployment assets (later phases)
├── .env.example                # environment template (no secrets)
└── README.md
```

---

## Getting Started

### Prerequisites

- Python 3.11+ (tested on 3.14)
- Node.js 20+ and npm
- A PostgreSQL database (Neon or local) — only the backend connects to it
- A Windows endpoint for the agent collectors

### 1. Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Configure environment (repository root .env)
Copy-Item ..\.env.example ..\.env
# Edit ..\.env and set DATABASE_URL and APP_SECRET_KEY

# Apply database migrations
.\.venv\Scripts\python.exe -m alembic upgrade head

# Create the first administrator
.\.venv\Scripts\python.exe -m tecxe_api.cli create-admin --email admin@example.com

# Run the API
.\.venv\Scripts\python.exe -m uvicorn tecxe_api.main:app --host 127.0.0.1 --port 8000
```

Interactive API docs: `http://127.0.0.1:8000/docs` in development (disabled in production).

### 2. Dashboard

```powershell
cd frontend
Copy-Item .env.example .env.local   # NEXT_PUBLIC_API_URL=http://127.0.0.1:8000
npm install
npm run dev                          # http://localhost:3000
```

Sign in with the administrator account created above.

### 3. Endpoint Agent

```powershell
cd agent
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Create a single-use enrollment token as an administrator (Dashboard → Settings → Enrollment tokens, or the API):

```powershell
$body = @{ label = "lab-endpoint"; ttl_seconds = 600 } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/enrollment-tokens `
  -Headers @{ Authorization = "Bearer <ADMIN_JWT>" } -ContentType application/json -Body $body
```

Enroll and run:

```powershell
.\.venv\Scripts\python.exe -m tecxe_agent enroll --server http://127.0.0.1:8000 --token <ENROLLMENT_TOKEN>
.\.venv\Scripts\python.exe -m tecxe_agent run
.\.venv\Scripts\python.exe -m tecxe_agent status
```

The agent stores its config at `%LOCALAPPDATA%\TECXE-Defender\agent.json`; the device credential is protected with Windows DPAPI.

---

## Configuration

Configuration is environment-driven; secrets never live in source or `NEXT_PUBLIC_*` variables. See [`.env.example`](.env.example).

| Variable | Component | Purpose |
|---|---|---|
| `APP_ENV` | Backend | `development` · `test` · `staging` · `production` |
| `APP_NAME` | Backend | Service display name |
| `APP_SECRET_KEY` | Backend | JWT signing secret (required outside dev/test) |
| `DATABASE_URL` | Backend | PostgreSQL SQLAlchemy URL (`postgresql+psycopg://...`) |
| `API_HOST` / `API_PORT` | Backend | Bind address |
| `LOG_LEVEL` | Backend | Structured JSON log verbosity |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Backend | Admin JWT lifetime (default 30) |
| `ENROLLMENT_TOKEN_TTL_SECONDS` | Backend | Default single-use enrollment token lifetime (default 600) |
| `ENDPOINT_OFFLINE_AFTER_SECONDS` | Backend | Heartbeat staleness threshold (default 90) |
| `CORS_ORIGINS` | Backend | Comma-separated dashboard origins |
| `NEXT_PUBLIC_API_URL` | Frontend | Backend base URL |

Agent settings (intervals, watched paths, queue limits) live in the per-user JSON config created by `tecxe_agent enroll`.

---

## Security Model

| Area | Implementation |
|---|---|
| Administrator auth | Email + password (PBKDF2-HMAC-SHA256, 600k iterations), signed short-lived JWT (HS256, issuer/audience checked), rate-limited login, no account enumeration, login audit records |
| RBAC | `admin`, `analyst`, `viewer` with explicit permission map; admin-only user management, enrollment tokens, endpoint revocation, audit access |
| Endpoint enrollment | Administrator issues short-lived, single-use, revocable enrollment token (stored as SHA-256 hash); agent exchanges it for a unique endpoint ID + high-entropy device credential (returned once, stored hashed) |
| Agent authentication | `Authorization: Bearer <endpoint_id>.<secret>`; endpoint identity is derived only from the credential, never from the request body; revoking an endpoint disables its credentials immediately |
| Event integrity | Per-event UUID; database uniqueness on `(endpoint_id, event_id)` with `ON CONFLICT DO NOTHING`; per-event accepted/duplicate/rejected results; acknowledgements only after commit |
| Input handling | Pydantic validation everywhere, bounded batch sizes (≤500 events), 16 KiB payload cap, sanitized validation errors (no submitted values echoed), generic 500 responses, no stack traces to clients |
| Transport | HTTPS only in production; TLS verification on by default in the agent |
| Secrets at rest | Agent credential DPAPI-protected on Windows; backend secrets via environment only; `.env` gitignored |
| Logging | Single-line JSON with whitelisted fields, per-request correlation IDs, secrets never logged |

**Reporting a vulnerability:** open a private security advisory on the repository rather than a public issue.

---

## API Overview

Base path: `/api/v1` (health endpoints are unversioned). Every response includes `X-Request-ID`; errors use `{"error": {"code", "message", "request_id", "details"}}`.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health/live` | — | Process liveness |
| GET | `/health/ready` | — | Dependency readiness (database probe) |
| POST | `/api/v1/auth/login` | — | Administrator login → JWT |
| GET | `/api/v1/auth/me` | User | Current identity |
| GET / POST | `/api/v1/users` | Admin | List / create users |
| PATCH | `/api/v1/users/{id}` | Admin | Role, status, password updates |
| GET / POST | `/api/v1/enrollment-tokens` | Admin | List / issue single-use enrollment tokens |
| DELETE | `/api/v1/enrollment-tokens/{id}` | Admin | Revoke unused token |
| POST | `/api/v1/agent/enroll` | Enrollment token | Register endpoint, receive device credential |
| POST | `/api/v1/agent/heartbeat` | Device credential | Health, queue stats, collector capabilities |
| POST | `/api/v1/agent/events` | Device credential | Idempotent event batch ingestion |
| GET | `/api/v1/endpoints` · `/{id}` | User | Endpoint list / detail with computed online status |
| POST | `/api/v1/endpoints/{id}/revoke` | Admin | Revoke endpoint and its credentials |
| GET | `/api/v1/endpoints/{id}/events` | User | Endpoint event history |
| GET | `/api/v1/events` | User | Recent events with filters |
| GET | `/api/v1/overview` | User | Dashboard summary metrics |
| GET | `/api/v1/audit-logs` | Admin | Audit trail |

---

## Roadmap & Phase Status

Development follows an 80-phase delivery plan. See [`docs/development/ROADMAP.md`](docs/development/ROADMAP.md) for the full phase list and per-phase status.

| Stage | Phases | Scope | Status |
|---|---|---|---|
| **1 — Foundation** | 01–05 | Architecture, repo setup, backend foundation, database foundation, frontend foundation | Complete |
| **2 — Identity & Endpoint Communication** | 06–10 | Authentication & RBAC, endpoint data model, Windows agent foundation, secure enrollment, authenticated sync | Complete |
| **3 — Monitoring & Detection** | 11–17 | Local event queue, process/file/network/user & system monitoring, detection rules, alert management | Implemented; deterministic detection and alert tests pass |
| **4 — Investigation & Intelligence** | 18–23 | Incident management, AI integration, alert intelligence, correlation, timelines, reports | Implemented; live OpenRouter calls verified 2026-12-19 (triage/eval endpoints) |
| **5 — Controlled Incident Response** | 24–27 | Response engine, approvals & policy, constrained endpoint actions, verification | Implemented: fixed allowlist, leases, local verification, bounded result reporting |
| **6 — Expansion & Product Readiness** | 28–30 | Linux agent, multi-endpoint operations, hardening & release | Implemented locally: Linux adapter, bounded operations, release checks and documentation |
| **7 — Production, Agent Power & Detection Depth** | 31–58 | CI/deployment, agent self-protection and signed updates, expanded telemetry (Windows/Linux/macOS), Sigma/YARA, baselines, custom rules, intel feeds, vulnerability inventory | Implemented; backend (129 tests) and agent (217 tests) suites pass |
| **8 — Hunting, Response Automation, AI Ops & Enterprise** | 59–80 | Threat-hunting query language, investigation timelines/graphs/process trees, read-only live console, approved forensics, retention/archival, SOAR playbooks, notifications/ticketing/SIEM/API keys, AI triage & guardrails, multi-tenancy, policy profiles, compliance, MFA/SSO/SCIM, audit hash chain | Implemented; migration `0006_phases_59_80` applied to the Neon development database; dashboard pages for every area |

---

## Testing

```powershell
# Backend
cd backend
.\.venv\Scripts\python.exe -m pytest

# Agent
cd agent
.\.venv\Scripts\python.exe -m pytest

# Frontend
cd frontend
npx tsc --noEmit
npm run build
```

---

## Documentation

- [Architecture Overview](docs/architecture/overview.md) — system boundaries, data ownership, identity & sync design
- [Architecture Decisions](docs/architecture/decisions/README.md) — decision record index
- [Development Guide](docs/development/README.md) — repository conventions and local setup
- [Backend Guide](backend/README.md) — endpoints, conventions, run & test instructions
- [Agent Guide](agent/README.md) — collectors, queue semantics, configuration, limitations
- [Frontend Guide](frontend/README.md) — dashboard structure, API client, auth flow
- [Contracts](contracts/README.md) — versioned cross-component schemas

---

## Known Limitations

- Windows collectors are polling-based; kernel-level ETW/eBPF-style eventing is not implemented.
- The Windows Security event log collector requires an elevated agent; otherwise it degrades to `unavailable` and reports that in heartbeat capabilities.
- Dashboard access tokens are held in browser `localStorage` until httpOnly session cookies are introduced.
- Login rate limiting is in-process per backend instance; ingestion uses the database-backed limiter. Horizontal scaling still needs the in-process limiter replaced with the shared store.
- Response execution is limited to a typed allowlist (process termination and tree kill, file quarantine/restore, endpoint isolation/restore, block-by-hash and restore). Destructive actions follow the approval tiers (automatic / approval-with-TTL / manual-only), use short-lived dispatch leases and endpoint-side verification, and leave an auditable result. Arbitrary commands are rejected; the live console is a fixed read-only command allowlist with no shell.
- OpenRouter integration is optional. Live calls were verified against the development instance (AI eval completed server-side, ~2 minutes for the full case set); without a configured key the AI endpoints return a clean `openrouter_not_configured` error and deterministic detection is unaffected.
- Migrations have been applied to the Neon **development** database (currently at `0006_phases_59_80`, head). No production database has been provisioned or migrated.
- The repository is committed and pushed to GitHub (`Bag-5/TECXE-Defender`, `main`). Production deployment (persistent backend hosting) is not yet in place; local/native deployment is documented in [`deployment/`](deployment/).

---

<div align="center">
<sub>TECXE-Defender — Detect. Investigate. Respond. Protect.</sub>
</div>
