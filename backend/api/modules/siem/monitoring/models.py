"""Проверенные интервалы и агрегаты. Исходные события здесь не хранятся."""

from typing import Any

from sqlalchemy import BigInteger, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from api.db.models import Base
from api.jobs import JobColumns


class SourceRun(JobColumns, Base):
    __tablename__ = "siem_source_run"

    demo: Mapped[bool]
    scope: Mapped[str] = mapped_column(String(64))
    start: Mapped[int] = mapped_column(BigInteger)
    end: Mapped[int] = mapped_column(BigInteger)
    step: Mapped[int]
    config: Mapped[dict[str, Any]] = mapped_column(JSONB)
    targets: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    scope_filter: Mapped[str]
    note: Mapped[str]
    requests: Mapped[int] = mapped_column(default=0)
    version: Mapped[int]


class SourceWindow(Base):
    __tablename__ = "siem_source_window"

    run_id: Mapped[int] = mapped_column(
        ForeignKey("siem_source_run.id", ondelete="CASCADE"), primary_key=True
    )
    ts: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    events: Mapped[int] = mapped_column(BigInteger)


class SourceCount(Base):
    __tablename__ = "siem_source_count"
    __table_args__ = (
        Index("ix_siem_source_count_run_key", "run_id", "source_key"),
        Index("ix_siem_source_count_run_asset", "run_id", "asset_id"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("siem_source_run.id", ondelete="CASCADE"))
    ts: Mapped[int] = mapped_column(BigInteger)
    kind: Mapped[str] = mapped_column(String(16))
    source_key: Mapped[str] = mapped_column(String(64))
    device_key: Mapped[str] = mapped_column(String(64))
    product_key: Mapped[str] = mapped_column(String(64))
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("asset.id", ondelete="SET NULL"))
    match: Mapped[str] = mapped_column(String(16))
    host: Mapped[str]
    ip: Mapped[str]
    uuid: Mapped[str]
    vendor: Mapped[str]
    product: Mapped[str]
    subsystem: Mapped[str]
    generator: Mapped[str]
    count: Mapped[int] = mapped_column(BigInteger)
    first_ms: Mapped[int] = mapped_column(BigInteger)
    last_ms: Mapped[int] = mapped_column(BigInteger)
