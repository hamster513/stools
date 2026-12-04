"""Move the installation filter into each InventoryFeed connection once."""
import os
import re

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = '071dac62b9fe'
down_revision = 'f426c105ea37'
branch_labels = None
depends_on = None


def upgrade():
    json_type = sa.JSON().with_variant(JSONB(), 'postgresql')
    op.add_column('asset_inventoryfeed', sa.Column('host_prefixes', json_type, nullable=False, server_default='[]'))
    # Legacy global setting: seed existing rows only. Invalid input must not block startup.
    prefixes = list(dict.fromkeys(p.strip() for p in os.getenv('STOOLS_INVENTORYFEED_HOST_PREFIXES', '').split(',') if p.strip()))
    if prefixes and len(prefixes) <= 128 and all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,62}', p) for p in prefixes):
        feed = sa.table('asset_inventoryfeed', sa.column('host_prefixes', json_type))
        op.execute(feed.update().values(host_prefixes=prefixes))


def downgrade():
    op.drop_column('asset_inventoryfeed', 'host_prefixes')
