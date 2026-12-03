"""InventoryFeed SQL connections with encrypted domain credentials."""
import sqlalchemy as sa
from alembic import op

revision = 'e315b9f4d026'
down_revision = 'd203af8bc614'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('asset_inventoryfeed',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('title', sa.String(255), nullable=False),
        sa.Column('host', sa.String(253), nullable=False),
        sa.Column('port', sa.Integer(), nullable=False),
        sa.Column('database', sa.String(128), nullable=False),
        sa.Column('realm', sa.String(253), nullable=False),
        sa.Column('username', sa.String(255), nullable=False),
        sa.Column('password', sa.Text(), nullable=False),
        sa.Column('kdc', sa.String(253), nullable=False),
        sa.Column('verify_tls', sa.Boolean(), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('schedule_id', sa.Integer(), sa.ForeignKey('platform_schedule.id', ondelete='SET NULL'), nullable=True))


def downgrade():
    op.drop_table('asset_inventoryfeed')
