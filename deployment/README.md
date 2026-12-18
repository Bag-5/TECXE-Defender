# Deployment

Native deployment only: no Docker. Sized for small hosts (about 4 GB RAM).

- `local/start.ps1`: starts the backend (and optionally the frontend) on Windows. Run `-Frontend -Prod` to use the built frontend, which uses less RAM than the dev server.
- `local/healthcheck.py`: stdlib health check for `/health/live` and `/health/ready`. Works locally, on staging, and in monitors.
- `production/linux/`: systemd units (memory-capped, hardened) and `install.sh`. The installer does not run migrations.
- Staging runbook: `docs/operations/staging.md`.

Never commit secrets, production credentials, or real endpoint telemetry.
