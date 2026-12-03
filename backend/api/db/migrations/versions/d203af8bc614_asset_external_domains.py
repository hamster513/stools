"""External DNS assets and their public addresses."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = 'd203af8bc614'
down_revision = 'a14b28c937de'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('asset_external_domain',
        sa.Column('name', sa.String(253), primary_key=True),
        sa.Column('dns', JSONB(), nullable=False), sa.Column('sources', JSONB(), nullable=False),
        sa.Column('checked_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('verified_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('partial', sa.Boolean(), nullable=False))
    op.create_table('asset_external_domain_ip',
        sa.Column('domain', sa.String(253), sa.ForeignKey('asset_external_domain.name', ondelete='CASCADE'), primary_key=True),
        sa.Column('address', sa.String(45), primary_key=True))
    op.create_index('ix_asset_external_domain_ip_address', 'asset_external_domain_ip', ['address'])


def downgrade():
    op.drop_table('asset_external_domain_ip')
    op.drop_table('asset_external_domain')
