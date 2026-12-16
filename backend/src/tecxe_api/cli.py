"""Administrative CLI for bootstrapping and maintaining the backend.

Usage:
    python -m tecxe_api.cli create-admin --email admin@example.com --password '...' --name "Admin"
    python -m tecxe_api.cli create-user --email analyst@example.com --password '...' --role analyst
"""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from tecxe_api.core.config import Settings
from tecxe_api.core.security import ROLES, hash_password
from tecxe_api.db.session import build_engine, build_session_factory
from tecxe_api.models import User
from tecxe_api.services.audit import record_audit


def _create_user(args: argparse.Namespace) -> int:
    settings = Settings()
    engine = build_engine(settings)
    if engine is None:
        print("DATABASE_URL is not configured.", file=sys.stderr)
        return 2
    factory = build_session_factory(engine)
    assert factory is not None

    email = args.email.strip().lower()
    password = args.password or getpass.getpass("Password (min 12 chars): ")
    if len(password) < 12:
        print("Password must be at least 12 characters.", file=sys.stderr)
        return 2

    with factory() as session:
        assert isinstance(session, Session)
        if session.scalar(select(User).where(User.email == email)) is not None:
            print(f"User {email} already exists.", file=sys.stderr)
            return 1
        role = prefer_admin(args) if args.command == "create-admin" else args.role
        user = User(
            email=email,
            full_name=(args.name or "").strip(),
            password_hash=hash_password(password),
            role=role,
            is_active=True,
        )
        session.add(user)
        session.flush()
        record_audit(
            session,
            actor_type="system",
            actor_id="cli",
            action="user.created",
            target_type="user",
            target_id=str(user.id),
            details={"email": email, "role": role, "via": "cli"},
        )
        session.commit()
        print(f"Created {role} user {email} ({user.id})")
    engine.dispose()
    return 0


def prefer_admin(args: argparse.Namespace) -> str:
    return "admin"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tecxe-api", description="TECXE-Defender backend CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    for command in ("create-admin", "create-user"):
        p = sub.add_parser(command)
        p.add_argument("--email", required=True)
        p.add_argument("--password", default=None, help="Omit to be prompted securely.")
        p.add_argument("--name", default="")
        if command == "create-user":
            p.add_argument("--role", choices=ROLES, default="viewer")

    args = parser.parse_args(argv)
    if args.command in ("create-admin", "create-user"):
        return _create_user(args)
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
