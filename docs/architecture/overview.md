# Architecture overview

## System boundary

TECXE-Defender is a modular monorepo with separately deployable endpoint agent, FastAPI backend, and Next.js frontend. `contracts/` defines versioned data exchanged across those boundaries. The backend is a modular monolith initially; split services only when operational or scaling evidence supports the added complexity.

```text
Windows agent (Linux adapter later)
  collectors -> normalized observations -> local deterministic detection
             -> durable SQLite outbox -> authenticated outbound HTTPS
                                             |
                                             v
                                     FastAPI backend
                              validation -> idempotent ingest
                              PostgreSQL/Neon via backend only
                              detections, alerts, incidents, audit
                                 |                       |
                             dashboard API          optional AI
                                 |              evidence-grounded only
                           Next.js UI
```

## Agent portability

The shared agent core owns lifecycle, configuration, normalized event envelopes, local rules, durable queue operations, retry policy, and transport interfaces. OS adapters own collection and OS service integration. Windows APIs and privilege-specific code stay under `agent/.../platforms/windows`; Linux-specific mechanisms belong under `platforms/linux`. Shared schemas must preserve source-specific metadata and capability information rather than flattening materially different OS semantics.

Detection must operate locally and centrally without an AI provider. AI findings are hypotheses linked to evidence, never authoritative events, permissions, or executable commands. Response operations, introduced in later phases, use a finite typed allowlist and explicit policy and approval checks.

## Event synchronization

Each normalized event has a stable UUID, endpoint identity, schema version, source, and event timestamp. The agent writes events to SQLite before treating them as queued. It submits bounded batches over authenticated HTTPS and retries transient failures with exponential backoff and jitter.

The backend validates each event, then inserts it transactionally using a uniqueness constraint such as `(endpoint_id, event_id)`. It acknowledges only after commit and returns per-event outcomes to support partial batches. The agent removes or marks only acknowledged events. Resending after a lost response is safe because ingestion is idempotent. This provides at-least-once transport with deduplicated persistence, not a claim of exactly-once networking.

Queue size/age limits, payload limits, retention, and disk-full behavior must be explicit. Any event loss due to limits must be surfaced through health telemetry; it must not be silent. SQLite file permissions and data minimization are required. Evaluate at-rest encryption against the endpoint threat model before collecting sensitive payloads.

## Identity and communication

Enrollment is initiated through an authenticated administrator workflow using a short-lived, single-use token. Over TLS, the agent establishes a unique endpoint identity and receives a revocable, scoped per-device credential. Store it using OS-protected storage and restrict access to the agent service identity. Authenticate every agent HTTPS request, bind authorization to the credential's endpoint on the server, and never trust a freely supplied endpoint ID as identity.

Use TLS, credential rotation/revocation, event UUID idempotency, bounded request sizes, rate limiting, and audit records for enrollment. Keep administrator sessions and agent identity separate. Outbound HTTPS polling/ingestion supports endpoint network boundaries; agents do not accept inbound connections. WebSockets are reserved for dashboard updates. Do not implement custom cryptography. Consider mutual TLS if certificate lifecycle management becomes operationally justified.

## Data ownership

The backend alone connects to PostgreSQL, whether hosted by Neon or elsewhere. SQLAlchemy models and Alembic migrations live in `backend/` and are not imported by the agent or frontend. The agent uses SQLite only for its local durable queue and minimal local state. The browser talks to the backend API and never receives a database credential.

Initial entity groups include users/roles, endpoints and device credentials, events, detections/rules, alerts, incidents/investigation records, response actions/approvals, and audit entries. Define tenant ownership and isolation before multi-organization support.

## Technology and infrastructure decisions

- Agent: Python initially; keep OS-specific collectors isolated.
- Backend: Python, FastAPI, SQLAlchemy, Alembic, PostgreSQL.
- Frontend: Next.js and TypeScript.
- Endpoint queue: SQLite.
- Neon: hosted PostgreSQL option; database access remains backend-only.
- Redis/workers, message broker, Kubernetes, and microservices: defer until measured workload or availability needs justify them.
- Production deployment and secure update/signing systems: design and validate before release; do not add them as empty scaffolding now.

## Decisions resolved for the foundation

- Severity uses the five levels already listed in the specification: Informational, Low, Medium, High, Critical. Severity and confidence are separate fields.
- SQLAlchemy with Alembic is the initial ORM and migration approach.
- Initial agent authentication uses short-lived enrollment plus per-device revocable credentials over TLS; no custom cryptography. Revisit mutual TLS when certificate lifecycle operations are available.
- Local-to-central synchronization is at-least-once with stable event IDs, transactional acknowledgements, and idempotent backend persistence.
- The initial backend is a modular monolith; optional AI and future response modules cannot become detection or authorization authorities.
