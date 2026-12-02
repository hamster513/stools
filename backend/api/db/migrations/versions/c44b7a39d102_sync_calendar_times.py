"""Allow additional local start times and index queue history by completion."""
from alembic import op
import sqlalchemy as sa

revision = "c44b7a39d102"
down_revision = "a14b28c937de"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("platform_schedule", sa.Column("additional_times", sa.JSON(), nullable=True))
    op.create_index("ix_sync_step_finished_at", "platform_sync_step", ["finished_at"])


def downgrade() -> None:
    op.drop_index("ix_sync_step_finished_at", table_name="platform_sync_step")
    op.drop_column("platform_schedule", "additional_times")
