"""Keep application ownership, comparable domain history and current evidence."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = '48f1b50a9d8e'
down_revision = 'ce2147d91a63'
branch_labels = None
depends_on = None

doc = sa.JSON().with_variant(JSONB(), 'postgresql')
timestamp = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table('radar_application',
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('revision', sa.Integer, nullable=False),
        sa.Column('data', doc, nullable=False),
        sa.Column('updated_at', timestamp, nullable=False),
        sa.Column('updated_by', sa.String(255), nullable=False))
    op.create_table('radar_domain_assessment',
        sa.Column('domain', sa.String(253), primary_key=True),
        sa.Column('data', doc, nullable=False),
        sa.Column('calculated_at', timestamp, nullable=False))
    op.create_table('radar_domain_observation',
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('domain', sa.String(253), nullable=False),
        sa.Column('kind', sa.String(24), nullable=False),
        sa.Column('at', timestamp, nullable=False),
        sa.Column('values', doc, nullable=False))
    op.create_index('ix_radar_domain_sample', 'radar_domain_observation', ['domain', 'kind', 'id'])
    op.create_table('radar_issue',
        sa.Column('key', sa.String(64), primary_key=True),
        sa.Column('scope', sa.Integer, nullable=False),
        sa.Column('domain', sa.String(253), nullable=False),
        sa.Column('data', doc, nullable=False),
        sa.Column('first_seen', timestamp, nullable=False),
        sa.Column('frozen', sa.Boolean, nullable=False),
        sa.Column('resolved_at', timestamp))
    op.create_table('radar_application_metric',
        sa.Column('day', sa.Date, primary_key=True),
        sa.Column('at', timestamp, nullable=False),
        sa.Column('outdated', sa.Integer))


def downgrade() -> None:
    for name in ('radar_application_metric', 'radar_issue', 'radar_domain_observation',
                 'radar_domain_assessment', 'radar_application'):
        op.drop_table(name)
