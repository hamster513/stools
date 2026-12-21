"""Store the reported release label for host list filters without loading observation payloads."""
import sqlalchemy as sa
from alembic import op

from api.modules.assets.services.os_lifecycle_backfill import backfill_os_identities

revision = "35c27ae9f6b8"
down_revision = "90e7f203ac41"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("asset_os_lifecycle_identity", sa.Column("release_label", sa.Text()))
    backfill_os_identities(op.get_bind(), rebuild=True, include_label=True)


def downgrade() -> None:
    op.drop_column("asset_os_lifecycle_identity", "release_label")
