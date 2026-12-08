"""Issued offline scopes and immutable imported web fingerprint observations."""
import datetime as dt
from typing import Any

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from api.db.models import Base
from api.modules.assets.models import JSONType
from api.timeutil import utcnow


class ExternalScanBundle(Base):
    __tablename__ = 'asset_external_scan_bundle'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_by: Mapped[str] = mapped_column(String(255))
    manifest: Mapped[dict[str, Any]] = mapped_column(JSONType)


class ExternalScanImport(Base):
    __tablename__ = 'asset_external_scan_import'
    __table_args__ = (UniqueConstraint('bundle_id', 'run_id', name='uq_external_scan_run'),)
    id: Mapped[int] = mapped_column(primary_key=True)
    bundle_id: Mapped[str] = mapped_column(ForeignKey('asset_external_scan_bundle.id'))
    run_id: Mapped[str] = mapped_column(String(36))
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    imported_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    imported_by: Mapped[str] = mapped_column(String(255))
    filename: Mapped[str] = mapped_column(String(150))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONType)


class ExternalScanResult(Base):
    __tablename__ = 'asset_external_scan_result'
    __table_args__ = (UniqueConstraint('import_id', 'target', name='uq_external_scan_target'),)
    id: Mapped[int] = mapped_column(primary_key=True)
    import_id: Mapped[int] = mapped_column(ForeignKey('asset_external_scan_import.id', ondelete='CASCADE'), index=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    target: Mapped[str] = mapped_column(String(512))
    scanned_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), index=True)
    data: Mapped[dict[str, Any]] = mapped_column(JSONType)
