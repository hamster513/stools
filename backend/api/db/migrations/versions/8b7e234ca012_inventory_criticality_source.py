"""Remember manual criticality, including explicit clearing."""
import sqlalchemy as sa
from alembic import op

revision = '8b7e234ca012'
down_revision = '071dac62b9fe'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('asset', sa.Column('criticality_source', sa.String(32), nullable=False, server_default=''))
    asset = sa.table('asset', sa.column('criticality'), sa.column('criticality_source'))
    op.execute(asset.update().where(asset.c.criticality != '').values(criticality_source='manual'))


def downgrade():
    op.drop_column('asset', 'criticality_source')
