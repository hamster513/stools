"""Keep interface addresses explicitly confirmed when merging assets."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "e92f1ba346ca"
down_revision = "d81e0af235b9"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("asset", sa.Column("preserved_ips", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.create_index("ix_asset_preserved_ips", "asset", ["preserved_ips"], postgresql_using="gin")


def downgrade():
    op.drop_index("ix_asset_preserved_ips", table_name="asset")
    op.drop_column("asset", "preserved_ips")
