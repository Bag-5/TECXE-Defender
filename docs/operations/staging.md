# Staging environment (Phase 33)

Staging is a hosted test copy of TECXE Defender. It is never production and holds only synthetic endpoint data.

## Database: a Neon branch

1. In the Neon console, create a branch named `staging` from the main project. Do not branch from production data that contains real telemetry.
2. Copy the branch's connection string. Store it only in the staging host's `/etc/tecxe/backend.env` (or the Windows service environment). Never commit it.

## Backend settings

```
APP_ENV=staging
DATABASE_URL=postgresql+psycopg://...neon.tech/...?sslmode=require
APP_SECRET_KEY=<unique random value, different from production>
RATE_LIMIT_BACKEND=database   # only if running more than one worker
JOB_WORKER_ENABLED=true
METRICS_TOKEN=<random value>  # optional, enables /metrics
```

`APP_ENV=staging` refuses to start without `APP_SECRET_KEY`.

## Applying migrations

Run these steps in order, and stop if any step fails.

1. **Backup.** In Neon, create a restore point or a branch snapshot named `pre-<revision>-<date>`.
2. **Review.** `alembic upgrade head --sql > migration.sql` and read it.
3. **Apply.** `alembic upgrade head`.
4. **Verify.** `alembic current` shows the head revision.
5. **Roll back if needed.** `alembic downgrade -1`, or restore the Neon snapshot.

## Smoke test

```
python deployment/local/healthcheck.py --url https://staging.example.com
```

Exit code 0 means `/health/live` and `/health/ready` (including the database) are healthy. After that, sign in to the dashboard with a staging-only admin created by `python -m tecxe_api.cli create-admin`.
