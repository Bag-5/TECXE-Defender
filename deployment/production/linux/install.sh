#!/usr/bin/env bash
# Phase 32: native install on a Linux host (no Docker). Run as root from the repo root.
# Does NOT apply database migrations: run `alembic upgrade head` separately after a backup.
set -euo pipefail

PREFIX=/opt/tecxe
id tecxe >/dev/null 2>&1 || useradd --system --home "$PREFIX" --shell /usr/sbin/nologin tecxe
install -d -o tecxe -g tecxe "$PREFIX" /var/log/tecxe
install -d -m 750 /etc/tecxe

rsync -a --delete --exclude .venv --exclude node_modules --exclude .next backend/ "$PREFIX/backend/"
rsync -a --delete --exclude node_modules --exclude .next frontend/ "$PREFIX/frontend/"

python3 -m venv "$PREFIX/backend/.venv"
"$PREFIX/backend/.venv/bin/pip" install --quiet "$PREFIX/backend"
(cd "$PREFIX/frontend" && npm ci --no-audit --no-fund && npm run build)
chown -R tecxe:tecxe "$PREFIX"

if [ ! -f /etc/tecxe/backend.env ]; then
  cat > /etc/tecxe/backend.env <<'ENV'
APP_ENV=production
# DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST/DB?sslmode=require
# APP_SECRET_KEY=<generate: python3 -c "import secrets;print(secrets.token_urlsafe(48))">
ENV
  chmod 640 /etc/tecxe/backend.env
  chown root:tecxe /etc/tecxe/backend.env
  echo "Edit /etc/tecxe/backend.env, then re-run or start the services."
fi

install -m 644 deployment/production/linux/tecxe-api.service /etc/systemd/system/
install -m 644 deployment/production/linux/tecxe-frontend.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now tecxe-api tecxe-frontend
"$PREFIX/backend/.venv/bin/python" deployment/local/healthcheck.py --retries 15
