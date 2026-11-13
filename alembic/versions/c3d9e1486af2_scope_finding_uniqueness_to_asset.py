"""scope_finding_uniqueness_to_asset

Scanner finding IDs are content hashes, so the same CVE found in two different
repositories produces the same `finding_id`. With a globally unique index,
ingesting one repository silently overwrote another repository's finding.
Uniqueness is therefore scoped to (finding_id, asset_name).

Revision ID: c3d9e1486af2
Revises: b7f2a4c9d108
Create Date: 2026-11-13 07:20:00.000000

"""
from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c3d9e1486af2"
down_revision: Union[str, Sequence[str], None] = "b7f2a4c9d108"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Replace the globally unique index with a plain lookup index.
    op.drop_index("ix_vulnerabilities_finding_id", table_name="vulnerabilities")
    op.create_index(
        "ix_vulnerabilities_finding_id", "vulnerabilities", ["finding_id"], unique=False
    )
    op.create_index(
        "uq_vulnerabilities_finding_asset",
        "vulnerabilities",
        ["finding_id", "asset_name"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_vulnerabilities_finding_asset", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_finding_id", table_name="vulnerabilities")
    op.create_index(
        "ix_vulnerabilities_finding_id", "vulnerabilities", ["finding_id"], unique=True
    )
