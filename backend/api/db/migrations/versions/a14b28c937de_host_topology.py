"""Manual host groups, VIP and NAT relations."""
import sqlalchemy as sa
from alembic import op

revision = "a14b28c937de"
down_revision = "f01c5d9748ab"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("asset_host_link_group",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("actor", sa.String(255), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False))
    op.create_table("asset_host_link_member",
        sa.Column("group_id", sa.Integer(), sa.ForeignKey("asset_host_link_group.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("asset.id", ondelete="RESTRICT"), primary_key=True))
    op.create_index("ix_asset_host_link_member_asset_id", "asset_host_link_member", ["asset_id"])
    op.create_table("asset_host_endpoint",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("group_id", sa.Integer(), sa.ForeignKey("asset_host_link_group.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("address", sa.String(64), nullable=False),
        sa.Column("record_asset_id", sa.Integer(), sa.ForeignKey("asset.id", ondelete="RESTRICT"), nullable=True, unique=True),
        sa.Column("target_ip", sa.String(64), nullable=False),
        sa.Column("target_host_id", sa.Integer(), sa.ForeignKey("asset.id", ondelete="RESTRICT"), nullable=True),
        sa.UniqueConstraint("group_id", "address"))
    op.create_index("ix_asset_host_endpoint_group_id", "asset_host_endpoint", ["group_id"])
    op.create_index("ix_asset_host_endpoint_address", "asset_host_endpoint", ["address"])


def downgrade():
    op.drop_table("asset_host_endpoint")
    op.drop_table("asset_host_link_member")
    op.drop_table("asset_host_link_group")
