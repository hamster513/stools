"""Ручные связи хостов и сетевых адресов; импорт не изменяет эти таблицы."""
import datetime as dt

from sqlalchemy import DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from api.db.models import Base, _utcnow


class HostLinkGroup(Base):
    __tablename__ = "asset_host_link_group"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    note: Mapped[str] = mapped_column(Text, default="")
    revision: Mapped[int] = mapped_column(default=1)
    actor: Mapped[str] = mapped_column(String(255))
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)


class HostLinkMember(Base):
    __tablename__ = "asset_host_link_member"
    group_id: Mapped[int] = mapped_column(ForeignKey("asset_host_link_group.id", ondelete="CASCADE"), primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("asset.id", ondelete="RESTRICT"), primary_key=True, index=True)


class HostEndpoint(Base):
    __tablename__ = "asset_host_endpoint"
    __table_args__ = (UniqueConstraint("group_id", "address"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("asset_host_link_group.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))
    address: Mapped[str] = mapped_column(String(64), index=True)
    record_asset_id: Mapped[int | None] = mapped_column(ForeignKey("asset.id", ondelete="RESTRICT"), unique=True, nullable=True)
    target_ip: Mapped[str] = mapped_column(String(64), default="")
    target_host_id: Mapped[int | None] = mapped_column(ForeignKey("asset.id", ondelete="RESTRICT"), nullable=True)
