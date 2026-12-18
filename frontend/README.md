# TECXE-Defender Frontend

Next.js (App Router) and TypeScript operator dashboard for TECXE-Defender. The browser communicates only with the TECXE-Defender backend HTTP API and never holds database credentials. UI language matches the project documentation (US English).

## Stack

- Next.js 16 (App Router, Turbopack builds)
- React 19
- TypeScript (strict mode)
- Plain CSS (`src/app/globals.css`) with CSS variables; no Tailwind and no UI component libraries

## Layout

```text
frontend/
  .env.example                 NEXT_PUBLIC_API_URL template
  next.config.mjs              Next.js config (Turbopack root pinned to this package)
  tsconfig.json                strict TypeScript config, "@/*" -> "src/*"
  package.json
  src/
    app/
      layout.tsx               Root layout: metadata ("TECXE-Defender") + AuthProvider
      globals.css              Dark security-operations styling, responsive shell
      login/page.tsx           Login form
      (dashboard)/
        layout.tsx             Wraps authenticated pages in AppShell
        page.tsx               Overview dashboard (auto-refresh every 10s)
        endpoints/page.tsx     Searchable/filterable endpoint table
        endpoints/[id]/page.tsx Endpoint detail: health, events, admin actions
        events/page.tsx        Event stream with category filter (auto-refresh)
        alerts/page.tsx        Alert review, filters, status and optional analysis (Phase 17+)
        incidents/page.tsx     Incident workflow, notes, timeline and reports (Phase 18+)
        response/page.tsx      Typed action records, policies and approval workflow (Phases 24–25)
        settings/page.tsx      Profile, admin sections, system readiness
    components/
      AppShell.tsx             Sidebar navigation + topbar + logout
      EventsTable.tsx          Shared events table and category badges
      ModulePlaceholder.tsx    Reusable empty-state for future modules
      ui.tsx                   Card, StatCard, badges, banners, table, etc.
      settings/
        UsersSection.tsx        Admin: list/create/patch users
        EnrollmentTokensSection.tsx  Admin: list/create/revoke tokens
        AuditLogsSection.tsx    Admin: audit log table
    lib/
      api.ts                   Typed API client + ApiError + token storage
      auth.tsx                 AuthProvider / useAuth (current user session)
      hooks.ts                 useApiData (fetch, refresh, visibility-aware polling)
      format.ts                Date, uptime, percent and payload formatting helpers
      types.ts                 API response types mirrored from the backend
```

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `NEXT_PUBLIC_API_URL` | `http://127.0.0.1:8000` | Base URL of the TECXE-Defender backend API |

Copy `.env.example` to `.env.local` and adjust if the backend runs elsewhere.

`NEXT_PUBLIC_*` variables are inlined into the browser bundle and are public. Never place secrets, API keys, database URLs, or credentials in `NEXT_PUBLIC_*` variables. This frontend requires no secrets at build or run time.

## Run

```bash
npm install
npm run dev
```

Then open http://localhost:3000. The backend API must be running and reachable at `NEXT_PUBLIC_API_URL` (default http://127.0.0.1:8000). The backend needs CORS configured to allow the dashboard origin.

Other scripts:

```bash
npm run typecheck   # tsc --noEmit
npm run build       # production build
npm run start       # serve the production build
```

## Build

```bash
npm run build
```

All data fetching happens client-side in `"use client"` components, so the production build requires no running API server. `/endpoints/[id]` is rendered dynamically on demand.

## Authentication behaviour

- `POST /api/v1/auth/login` returns an access token that is stored in `localStorage` under the key `tecxe_access_token`.
- Every authenticated request attaches `Authorization: Bearer <token>`.
- `AuthProvider` calls `GET /api/v1/auth/me` on load when a token is present; the dashboard shell redirects to `/login` when unauthenticated.
- Any `401` on an authenticated request clears the stored token and redirects to `/login`.
- Backend error envelopes (`{"error": {"code", "message", "request_id", "details?"}}`) are surfaced through the `ApiError` class.

### Known limitation: token storage

The access token is stored in `localStorage`, which is readable by any script running on the same origin. This is a documented limitation and will be replaced by httpOnly cookie-based sessions once the backend supports them. Do not treat this frontend as hardened against XSS until that change lands.

## Roles

- `admin`: full access, including Users, Enrollment tokens, Audit logs, creating enrollment tokens and revoking endpoints.
- `analyst`: operational read/write access for alerts, incidents, reports, and requesting typed response actions; cannot approve response actions or administer users/policies.
- `viewer`: read-only operational access.
- `admin`: includes user, enrollment, audit, policy, and approval administration.

The backend enforces authorization; hiding UI is a usability measure only.

## Response execution boundary

Alert, incident, and response pages use backend data. The response page manages typed action records, administrator policies, approvals, dispatch state, execution results, and verification status. The endpoint executor accepts only the backend's supported process-termination and hash-verified quarantine actions; arbitrary commands are never exposed by the UI.
