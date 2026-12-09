"""Keep RHEL point releases and independently verified support programs."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

from api.modules.assets.services.os_lifecycle_backfill import backfill_os_identities

revision = '90e7f203ac41'
down_revision = '2fd6abd79f61'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('asset_os_lifecycle_release', sa.Column('support_options', JSONB(), nullable=False, server_default=sa.text("'{}'")))
    op.add_column('asset_os_lifecycle_entitlement', sa.Column('program', sa.String(32)))
    # Only derived keys change. Original observations and verified old-release contracts remain intact.
    backfill_os_identities(op.get_bind(), rebuild=True)
    op.execute("DELETE FROM asset_os_lifecycle_alias WHERE product='rhel' AND key NOT LIKE '%.%'")


def downgrade() -> None:
    op.execute("UPDATE asset_os_lifecycle_identity SET key=split_part(key,'.',1) WHERE product='rhel'")
    op.execute("INSERT INTO asset_os_lifecycle_alias(product,key,cycle) SELECT product,cycle,cycle FROM asset_os_lifecycle_release WHERE product='rhel' AND cycle NOT LIKE '%.%' ON CONFLICT (product,key) DO NOTHING")
    op.drop_column('asset_os_lifecycle_entitlement', 'program')
    op.drop_column('asset_os_lifecycle_release', 'support_options')
