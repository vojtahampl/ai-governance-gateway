"""provider_registry exit strategy columns (DORA Art. 28)

Revision ID: 023
Revises: 022
Create Date: 2026-06-18
"""

import sqlalchemy as sa
from alembic import op

revision = "023"
down_revision = "022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "provider_registry",
        sa.Column("substitutability_score", sa.Integer, nullable=True),
    )
    op.add_column(
        "provider_registry",
        sa.Column("migration_timeline_days", sa.Integer, nullable=True),
    )
    op.add_column(
        "provider_registry",
        sa.Column("data_portability_format", sa.String(100), nullable=True),
    )
    op.add_column(
        "provider_registry",
        sa.Column("last_exit_drill_date", sa.Date, nullable=True),
    )


def downgrade() -> None:
    op.drop_column("provider_registry", "last_exit_drill_date")
    op.drop_column("provider_registry", "data_portability_format")
    op.drop_column("provider_registry", "migration_timeline_days")
    op.drop_column("provider_registry", "substitutability_score")
