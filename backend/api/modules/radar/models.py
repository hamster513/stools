"""Nginx inventory and immutable import snapshots."""
from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from api.db.models import Base, _utcnow

JSONType = JSON().with_variant(JSONB(), 'postgresql')


class RadarServer(Base):
    __tablename__ = 'radar_server'
    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True)
    latest_snapshot_id: Mapped[int | None] = mapped_column(nullable=True)
    search_text: Mapped[str] = mapped_column(Text, default='')


class RadarSnapshot(Base):
    __tablename__ = 'radar_snapshot'
    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey('radar_server.id', ondelete='CASCADE'), index=True)
    imported_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    original_encrypted: Mapped[str] = mapped_column(Text)
    document: Mapped[dict[str, Any]] = mapped_column(JSONType)


class NettraceConfig(Base):
    __tablename__ = 'radar_nettrace_config'
    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(String(1024), default='')
    token_encrypted: Mapped[str] = mapped_column(Text, default='')
    ca_pem: Mapped[str] = mapped_column(Text, default='')
    enabled: Mapped[bool] = mapped_column(default=False)
    generation: Mapped[int] = mapped_column(default=1)
    latest_snapshot_id: Mapped[int | None] = mapped_column(nullable=True)
    synced_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_request_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_evaluation_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class NettraceSnapshot(Base):
    __tablename__ = 'radar_nettrace_snapshot'
    id: Mapped[int] = mapped_column(primary_key=True)
    generation: Mapped[int] = mapped_column(index=True)
    snapshot_set_id: Mapped[str] = mapped_column(String(64), index=True)
    collected_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    snapshot_set: Mapped[dict[str, Any]] = mapped_column(JSONType)
    device_count: Mapped[int] = mapped_column(default=0)
    warnings: Mapped[list[str]] = mapped_column(JSONType, default=list)


class NettraceDevice(Base):
    __tablename__ = 'radar_nettrace_device'
    id: Mapped[int] = mapped_column(primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey('radar_nettrace_snapshot.id', ondelete='CASCADE'), index=True)
    device_id: Mapped[str] = mapped_column(String(64), index=True)
    name: Mapped[str] = mapped_column(String(255))
    document: Mapped[dict[str, Any]] = mapped_column(JSONType)


class FirewallEntry(Base):
    __tablename__ = 'radar_firewall_entry'
    device_row_id: Mapped[int] = mapped_column(ForeignKey('radar_nettrace_device.id', ondelete='CASCADE'), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), primary_key=True)
    ref: Mapped[str] = mapped_column(Text, primary_key=True)
    ordinal: Mapped[int]
    data: Mapped[dict[str, Any]] = mapped_column(JSONType)
    __table_args__ = (Index('ix_radar_firewall_entry_order', 'device_row_id', 'kind', 'ordinal'),)


class PublicationAccess(Base):
    __tablename__ = 'radar_publication_access'
    device_row_id: Mapped[int] = mapped_column(ForeignKey('radar_nettrace_device.id', ondelete='CASCADE'), primary_key=True)
    publication_index: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[str] = mapped_column(String(12), index=True)
    data: Mapped[dict[str, Any]] = mapped_column(JSONType)


class NettraceEvaluation(Base):
    __tablename__ = 'radar_nettrace_evaluation'
    id: Mapped[int] = mapped_column(primary_key=True)
    generation: Mapped[int] = mapped_column(index=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey('platform_sync_run.id', ondelete='SET NULL'), nullable=True)
    request: Mapped[dict[str, Any]] = mapped_column(JSONType)
    request_hash: Mapped[str] = mapped_column(String(64), index=True)
    snapshot_set_id: Mapped[str] = mapped_column(String(64), default='', index=True)
    snapshot_set: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    response: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    verdict: Mapped[str] = mapped_column(String(16), default='unknown')
    consistent: Mapped[bool] = mapped_column(default=False)
    warnings: Mapped[list[str]] = mapped_column(JSONType, default=list)
    cache_source_id: Mapped[int | None] = mapped_column(nullable=True)


class RadarAddressBinding(Base):
    __tablename__ = 'radar_address_binding'
    server_id: Mapped[int] = mapped_column(ForeignKey('radar_server.id', ondelete='CASCADE'), primary_key=True)
    addresses: Mapped[list[str]] = mapped_column(JSONType, default=list)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class RadarApplication(Base):
    __tablename__ = 'radar_application'
    id: Mapped[int] = mapped_column(primary_key=True)
    revision: Mapped[int] = mapped_column(default=1)
    data: Mapped[dict[str, Any]] = mapped_column(JSONType)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_by: Mapped[str] = mapped_column(String(255))


class RadarDomainAssessment(Base):
    """Last calculated evidence, independent of temporary DNS inventory rows."""
    __tablename__ = 'radar_domain_assessment'
    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    data: Mapped[dict[str, Any]] = mapped_column(JSONType)
    calculated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))


class RadarDomainObservation(Base):
    """Only keep comparable changes. A gap never replaces the last good sample."""
    __tablename__ = 'radar_domain_observation'
    __table_args__ = (Index('ix_radar_domain_sample', 'domain', 'kind', 'id'),)
    id: Mapped[int] = mapped_column(primary_key=True)
    domain: Mapped[str] = mapped_column(String(253))
    kind: Mapped[str] = mapped_column(String(24))
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    values: Mapped[list[str]] = mapped_column(JSONType)


class RadarIssue(Base):
    """Stable evidence key. Human decisions stay in the shared findings service."""
    __tablename__ = 'radar_issue'
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    scope: Mapped[int]
    domain: Mapped[str] = mapped_column(String(253))
    data: Mapped[dict[str, Any]] = mapped_column(JSONType)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    frozen: Mapped[bool]
    resolved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))


class RadarApplicationMetric(Base):
    __tablename__ = 'radar_application_metric'
    day: Mapped[dt.date] = mapped_column(primary_key=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    outdated: Mapped[int | None]
