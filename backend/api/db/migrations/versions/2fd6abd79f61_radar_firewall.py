"""Store snapshot-scoped NetTrace rule evidence and publication decisions."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = '2fd6abd79f61'
down_revision = '7e85036c9a42'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('radar_firewall_entry',
                    sa.Column('device_row_id', sa.Integer, sa.ForeignKey('radar_nettrace_device.id', ondelete='CASCADE'), primary_key=True),
                    sa.Column('kind', sa.String(8), primary_key=True),
                    sa.Column('ref', sa.Text, primary_key=True),
                    sa.Column('ordinal', sa.Integer, nullable=False),
                    sa.Column('data', JSONB, nullable=False))
    op.create_index('ix_radar_firewall_entry_order', 'radar_firewall_entry', ['device_row_id', 'kind', 'ordinal'])
    op.create_table('radar_publication_access',
                    sa.Column('device_row_id', sa.Integer, sa.ForeignKey('radar_nettrace_device.id', ondelete='CASCADE'), primary_key=True),
                    sa.Column('publication_index', sa.Integer, primary_key=True),
                    sa.Column('status', sa.String(12), nullable=False),
                    sa.Column('data', JSONB, nullable=False))
    op.create_index('ix_radar_publication_access_status', 'radar_publication_access', ['status'])


def downgrade():
    op.drop_table('radar_publication_access')
    op.drop_table('radar_firewall_entry')
