"""Lease and record approved endpoint response execution.

Revision ID: 0003_response_execution
Revises: 0002_defense_ops
Create Date: 2026-12-16
"""
from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0003_response_execution"
down_revision: Union[str, None] = "0002_defense_ops"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("response_actions", sa.Column("execution_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("response_actions", sa.Column("dispatch_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("response_actions", sa.Column("execution_attempts", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("response_actions", sa.Column("execution_result_id", sa.Uuid(), nullable=True))
    op.create_index("ix_response_actions_execution_result_id", "response_actions", ["execution_result_id"], unique=True)
    op.create_index("ix_response_actions_dispatch", "response_actions", ["endpoint_id", "status", "dispatch_expires_at"])
    op.alter_column("response_actions", "execution_attempts", server_default=None)


def downgrade() -> None:
    op.drop_index("ix_response_actions_dispatch", table_name="response_actions")
    op.drop_index("ix_response_actions_execution_result_id", table_name="response_actions")
    op.drop_column("response_actions", "execution_result_id")
    op.drop_column("response_actions", "execution_attempts")
    op.drop_column("response_actions", "dispatch_expires_at")
    op.drop_column("response_actions", "execution_expires_at")
