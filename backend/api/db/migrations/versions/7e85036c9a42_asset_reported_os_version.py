"""Record whether the inventory supplied an OS version, including unmapped releases."""
import sqlalchemy as sa
from alembic import op

from api.modules.assets.services.os_lifecycle_backfill import backfill_os_identities

revision = "7e85036c9a42"
down_revision = "48c6a39ed710"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("asset_os_lifecycle_identity", sa.Column("version_reported", sa.Boolean()))
    backfill_os_identities(op.get_bind())
    op.alter_column("asset_os_lifecycle_identity", "version_reported", nullable=False, server_default=sa.false())


def downgrade() -> None:
    op.drop_column("asset_os_lifecycle_identity", "version_reported")
