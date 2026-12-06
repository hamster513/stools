"""Weekly fleet totals. The store contains no individual hosts or findings."""
import datetime as dt

from sqlalchemy import JSON, Date, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from api.db.models import Base


class VmWeeklyStats(Base):
    __tablename__ = "vm_weekly_stats"

    week_start: Mapped[dt.date] = mapped_column(Date, primary_key=True)
    measured_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    source_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    coverage: Mapped[str] = mapped_column(String(16))
    counts: Mapped[dict[str, dict[str, int]]] = mapped_column(JSON)
