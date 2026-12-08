"""Operating system release calendars and per-host extended support."""
import sqlalchemy as sa
from alembic import op

revision = "48c6a39ed710"
down_revision = "2af86db9c701"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("asset_os_lifecycle_identity",
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("asset.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("product", sa.String(32), nullable=False), sa.Column("key", sa.String(96), nullable=False))
    op.create_index("ix_asset_os_lifecycle", "asset_os_lifecycle_identity", ["product", "key"])
    ts = sa.DateTime(timezone=True)
    op.create_table("asset_os_lifecycle_source",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("source_url", sa.Text(), nullable=False), sa.Column("checked_at", ts, nullable=False),
        sa.Column("last_success_at", ts), sa.Column("updated_at", ts), sa.Column("error", sa.Text()))
    op.create_table("asset_os_lifecycle_release",
        sa.Column("product", sa.String(32), primary_key=True), sa.Column("cycle", sa.String(64), primary_key=True),
        sa.Column("source_id", sa.String(64), sa.ForeignKey("asset_os_lifecycle_source.id"), nullable=False),
        sa.Column("last_seen_at", ts, nullable=False),
        sa.Column("source_url", sa.Text(), nullable=False), sa.Column("source_note", sa.Text()),
        sa.Column("build", sa.String(16)), sa.Column("standard_until", sa.Date()),
        sa.Column("limited_after", sa.Date()), sa.Column("extended_until", sa.Date()),
        sa.Column("extension", sa.String(16), nullable=False), sa.Column("state", sa.String(16), nullable=False))
    op.create_index("ix_asset_os_lifecycle_release_source_id", "asset_os_lifecycle_release", ["source_id"])
    op.create_table("asset_os_lifecycle_alias",
        sa.Column("product", sa.String(32), primary_key=True), sa.Column("key", sa.String(96), primary_key=True),
        sa.Column("cycle", sa.String(64), nullable=False), sa.ForeignKeyConstraint(["product", "cycle"],
            ["asset_os_lifecycle_release.product", "asset_os_lifecycle_release.cycle"], ondelete="CASCADE"))
    op.create_table("asset_os_lifecycle_entitlement",
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("asset.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("product", sa.String(32), primary_key=True), sa.Column("cycle", sa.String(64), primary_key=True),
        sa.Column("confirmed", sa.Boolean(), nullable=False), sa.Column("covered_until", sa.Date()),
        sa.Column("verified_at", ts, nullable=False), sa.Column("verified_by", sa.String(255), nullable=False))
    op.execute("""INSERT INTO platform_schedule (module,kind,target_id,interval_hours,enabled,next_run_at)
        SELECT 'vm','ref_os-lifecycle',0,24,online, CASE WHEN online THEN CURRENT_TIMESTAMP + INTERVAL '24 hours' END
        FROM (SELECT EXISTS(SELECT 1 FROM platform_schedule WHERE module='vm' AND target_id=0 AND enabled
              AND kind IN ('ref_epss','ref_nvd','ref_exploitdb','ref_msf','ref_attack','ref_kev','ref_ghsa',
                           'ref_trivy','ref_oval')) AS online) flags
        ON CONFLICT (module,kind,target_id) DO NOTHING""")


def downgrade() -> None:
    op.execute("DELETE FROM platform_schedule WHERE module='vm' AND kind='ref_os-lifecycle' AND target_id=0")
    for table in ("entitlement", "alias", "release", "source", "identity"):
        op.drop_table("asset_os_lifecycle_" + table)
