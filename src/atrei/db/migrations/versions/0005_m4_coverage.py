"""M4 schema: OpenAPI endpoints for the coverage ledger and OAST tokens with callbacks.

Revision ID: 0005_m4_coverage
Revises: 0004_m3_agent_runtime
Create Date: 2026-12-25
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_m4_coverage"
down_revision = "0004_m3_agent_runtime"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "api_endpoints",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "engagement_id",
            sa.String(36),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("method", sa.String(8), nullable=False),
        sa.Column("path", sa.String(512), nullable=False),
        sa.Column("operation_id", sa.String(200), nullable=True),
        sa.Column("summary", sa.String(512), nullable=False),
        sa.Column("auth_required", sa.Boolean(), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "engagement_id", "method", "path", name="uq_api_endpoints_eng_method_path"
        ),
    )
    op.create_index("ix_api_endpoints_engagement_id", "api_endpoints", ["engagement_id"])

    op.create_table(
        "oast_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "engagement_id",
            sa.String(36),
            sa.ForeignKey("engagements.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("token", sa.String(64), nullable=False),
        sa.Column("description", sa.String(300), nullable=False),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("callback_count", sa.Integer(), nullable=False),
        sa.Column("first_callback_at", sa.DateTime(), nullable=True),
        sa.Column("last_callback_at", sa.DateTime(), nullable=True),
        sa.Column("callbacks", sa.JSON(), nullable=False),
    )
    op.create_index("ix_oast_tokens_engagement_id", "oast_tokens", ["engagement_id"])
    op.create_index("ix_oast_tokens_token", "oast_tokens", ["token"], unique=True)


def downgrade() -> None:
    op.drop_table("oast_tokens")
    op.drop_table("api_endpoints")
