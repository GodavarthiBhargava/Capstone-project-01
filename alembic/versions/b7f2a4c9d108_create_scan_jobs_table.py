"""create_scan_jobs_table

Tracks automated clone -> scan -> score pipeline runs launched from the UI.

Revision ID: b7f2a4c9d108
Revises: 3e311d772aa8
Create Date: 2026-11-13 07:05:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "b7f2a4c9d108"
down_revision: Union[str, Sequence[str], None] = "3e311d772aa8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB, "postgresql")


def upgrade() -> None:
    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.String(length=64), nullable=False),
        sa.Column("repo_url", sa.String(length=1024), nullable=False),
        sa.Column("repo_name", sa.String(length=255), nullable=False),
        sa.Column("branch", sa.String(length=255), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("clone_path", sa.String(length=1024), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="queued"),
        sa.Column("stage", sa.String(length=128), nullable=False, server_default="Queued"),
        sa.Column("progress", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("scanners", JSONType, nullable=True),
        sa.Column("logs", JSONType, nullable=True),
        sa.Column("total_findings", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("critical_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("high_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("medium_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("low_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("average_risk_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("duplicates_merged", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("artifacts_dir", sa.String(length=1024), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_id"),
    )
    op.create_index("ix_scan_jobs_scan_id", "scan_jobs", ["scan_id"], unique=True)
    op.create_index("ix_scan_jobs_repo_name", "scan_jobs", ["repo_name"])
    op.create_index("ix_scan_jobs_status", "scan_jobs", ["status"])
    op.create_index("ix_scan_jobs_created_at", "scan_jobs", ["created_at"])
    op.create_index("ix_scan_jobs_status_created", "scan_jobs", ["status", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_scan_jobs_status_created", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_created_at", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_status", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_repo_name", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_scan_id", table_name="scan_jobs")
    op.drop_table("scan_jobs")
