"""Store weekly VM counts by OS and enable their scheduled collection."""
import datetime as dt
import os
from zoneinfo import ZoneInfo

import sqlalchemy as sa
from alembic import op

revision = "0ce618bed250"
down_revision = "9c8d4fe206ab"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vm_weekly_stats",
        sa.Column("week_start", sa.Date(), primary_key=True),
        sa.Column("measured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_at", sa.DateTime(timezone=True)),
        sa.Column("coverage", sa.String(16), nullable=False),
        sa.Column("counts", sa.JSON(), nullable=False),
    )
    tz = ZoneInfo(os.environ.get("STOOLS_TZ", "UTC"))
    now = dt.datetime.now(tz)
    # Tuesday locally always falls in the same ISO week in UTC.
    tuesday = now.date() + dt.timedelta(days=1 - now.weekday())
    next_run = dt.datetime.combine(tuesday, dt.time(3, 30), tzinfo=tz)
    if next_run <= now:
        next_run += dt.timedelta(weeks=1)
    op.get_bind().execute(sa.text("""
        INSERT INTO platform_schedule (module, kind, target_id, interval_hours, weekdays,
                                       run_time, enabled, next_run_at)
        VALUES ('vm', 'weekly_stats', 0, 168, '1', '03:30', true, :next_run)
    """), {"next_run": next_run.astimezone(dt.UTC)})


def downgrade() -> None:
    op.execute("DELETE FROM platform_schedule WHERE module='vm' AND kind='weekly_stats' AND target_id=0")
    op.drop_table("vm_weekly_stats")
