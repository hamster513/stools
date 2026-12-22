"""Статистика поступления событий SIEM. Только новые таблицы."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "ce2147d91a63"
down_revision = "35c27ae9f6b8"
branch_labels = None
depends_on = None


def upgrade():
    def columns(names, typ):
        return [sa.Column(n, typ, nullable=False) for n in names.split()]

    op.create_table(
        "siem_source_run",
        sa.Column("id", sa.Integer, primary_key=True),
        *columns("kind stage", sa.String(32)),
        *columns("status", sa.String(16)),
        *columns("progress requests version step", sa.Integer),
        *columns("processed start end", sa.BigInteger),
        sa.Column("total", sa.BigInteger),
        *columns("message note scope_filter", sa.String),
        sa.Column("error", sa.Text),
        *columns("cancel_requested demo", sa.Boolean),
        *columns("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        *columns("started_by", sa.String(255)),
        *columns("scope", sa.String(64)),
        *columns("config targets", JSONB),
    )
    for name in ("kind", "status"):
        op.create_index(f"ix_siem_source_run_{name}", "siem_source_run", [name])
    op.create_table(
        "siem_source_window",
        sa.Column(
            "run_id",
            sa.Integer,
            sa.ForeignKey("siem_source_run.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("ts", sa.BigInteger, primary_key=True),
        *columns("events", sa.BigInteger),
    )
    op.create_table(
        "siem_source_count",
        sa.Column("id", sa.BigInteger, primary_key=True),
        sa.Column(
            "run_id",
            sa.Integer,
            sa.ForeignKey("siem_source_run.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("asset.id", ondelete="SET NULL")),
        *columns("ts count first_ms last_ms", sa.BigInteger),
        *columns("kind match", sa.String(16)),
        *columns("source_key device_key product_key", sa.String(64)),
        *columns("host ip uuid vendor product subsystem generator", sa.String),
    )
    op.create_index("ix_siem_source_count_run_key", "siem_source_count", ["run_id", "source_key"])
    op.create_index("ix_siem_source_count_run_asset", "siem_source_count", ["run_id", "asset_id"])


def downgrade():
    op.drop_table("siem_source_count")
    op.drop_table("siem_source_window")
    op.drop_table("siem_source_run")
