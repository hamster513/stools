"""Read-only, field-allowlisted adapters for the IRP service."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from datetime import datetime
from ipaddress import ip_address
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints, model_validator
from sqlalchemy import (
    ColumnElement,
    RowMapping,
    Select,
    String,
    case,
    cast,
    false,
    func,
    or_,
    select,
)
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.exc import DBAPIError, PendingRollbackError, SQLAlchemyError
from sqlalchemy.orm import Session, SessionTransaction
from sqlalchemy.sql import Subquery

from api.modules.assets.models import Asset, AssetObservation, AssetUser, Network
from api.modules.assets.topology_models import HostEndpoint
from api.modules.ksc.models import KscHost, KscSnapshot
from api.modules.vm.models import VmHost, VmHostCve, VmRefAttack
from api.modules.vm.risk_models import RiskHost, asset_risk_host_ids, sbom_risk_hosts
from api.modules.vm.sbom_models import HostSbomScan, VmHostCoverage
from api.modules.vm.services.irp_summary import RiskSettingsError, risk_summary
from api.routers.irp_assets import (
    AssetDataError,
    addresses_for_assets,
    asset_aliases,
    asset_summary,
    canonical_asset_links,
    resolve_assets,
)
from api.routers.irp_exposure import exposure
from api.routers.irp_owners import OwnerDataError, account_details, canonical_user_links
from api.timeutil import as_aware_utc, utcnow

Source = Literal["assets", "accounts", "av", "vm", "attack", "exposure"]
SOURCES: tuple[Source, ...] = ("assets", "accounts", "av", "vm", "attack")
MAX_MATCHES = 20


class Entity(BaseModel):
    kind: Literal["ip", "host", "user", "domain", "hash"]
    value: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)]

    @model_validator(mode="after")
    def normalize_ip(self) -> Entity:
        if self.kind == "ip":
            if "%" in self.value:
                raise ValueError("invalid IP address")
            self.value = str(ip_address(self.value))
        return self


class EnrichmentRequest(BaseModel):
    entities: list[Entity] = Field(max_length=20)
    sources: list[Source] = Field(default_factory=lambda: list(SOURCES), max_length=len(SOURCES) + 1)


ResultStatus = Literal["ok", "not_found", "not_configured", "ambiguous", "error"]


class EnrichmentResult(BaseModel):
    entity: Entity
    source: Source
    status: ResultStatus
    observed_at: datetime | None = None
    fetched_at: datetime
    data: dict[str, object] = Field(default_factory=dict)
    error: str | None = None


# Observation dates are selected separately so no source metadata or raw records leave the adapter.
AdapterResult = tuple[ResultStatus, dict[str, object], datetime | None]


def _matches(rows: Sequence[RowMapping | Mapping[str, Any]], *, observed: str | None = None) -> AdapterResult:
    if not rows:
        return "not_found", {}, None
    matches = []
    for row in rows[:MAX_MATCHES]:
        match = dict(row)
        if observed:
            match.pop(observed)
        if "id" in match:
            match["id"] = str(match["id"])
        matches.append(match)
    timestamp = rows[0][observed] if observed and len(rows) == 1 else None
    return (
        "ambiguous" if len(rows) > 1 else "ok",
        {"matches": matches, "truncated": len(rows) > MAX_MATCHES},
        as_aware_utc(timestamp) if timestamp is not None else None,
    )


def _assets(db: Session, entity: Entity) -> AdapterResult:
    assets = resolve_assets(db, entity.kind, entity.value, MAX_MATCHES + 1)
    if not assets:
        return "not_found", {}, None
    visible = assets[:MAX_MATCHES]
    addresses = addresses_for_assets(db, visible)
    network_ids = {asset.network_id for asset in visible if asset.network_id is not None}
    networks = {row.id: ((row.zone or "").strip() or None, (row.site or "").strip() or None)
                for row in db.execute(select(Network.id, Network.zone, Network.site).where(Network.id.in_(network_ids)))}
    matches = []
    for asset in visible:
        zone, site = networks.get(asset.network_id, (None, None))
        matches.append({**asset_summary(asset), "addresses": addresses[asset.id], "os": asset.os,
                        "criticality": asset.criticality, "zone": zone, "site": site})
    observed = assets[0].last_seen if len(assets) == 1 else None
    return ("ambiguous" if len(assets) > 1 else "ok", {
        "matches": matches, "truncated": len(assets) > MAX_MATCHES,
    }, as_aware_utc(observed) if observed is not None else None)


def _accounts(db: Session, entity: Entity) -> AdapterResult:
    if entity.kind != "user":
        return "not_found", {}, None
    value = entity.value.lower()
    origins = select(AssetUser.id).where(or_(
        func.lower(AssetUser.name_key) == value, func.lower(AssetUser.sam) == value, func.lower(AssetUser.upn) == value,
    ))
    links = canonical_user_links(origins).subquery()
    users = list(db.scalars(select(AssetUser).where(AssetUser.id.in_(select(links.c.id)))
                            .order_by(AssetUser.id).limit(MAX_MATCHES + 1)))
    details = account_details(db, users[:MAX_MATCHES])
    rows = [{"id": user.id, "sam": user.sam, "domain": user.domain, "enabled": user.enabled,
             "last_seen": user.last_seen, **details.get(user.id, {})} for user in users]
    return _matches(rows, observed="last_seen")


def _av(db: Session, entity: Entity) -> AdapterResult:
    value = entity.value.lower()
    if entity.kind == "ip":
        match = func.lower(KscHost.ip) == value
    elif entity.kind in ("host", "domain"):
        match = or_(func.lower(KscHost.name) == value, func.lower(KscHost.fqdn) == value)
    else:
        return "not_found", {}, None
    assets = resolve_assets(db, entity.kind, value, limit=2)
    if len(assets) > 1:
        return "ambiguous", {"matches": [], "truncated": False}, None
    latest = select(
        KscSnapshot.id, KscSnapshot.server_id, KscSnapshot.collected_at,
        func.row_number().over(
            partition_by=KscSnapshot.server_id, order_by=(KscSnapshot.collected_at.desc(), KscSnapshot.id.desc()),
        ).label("position"),
    ).subquery()
    if assets:
        aliases = asset_aliases([assets[0].id])
        keys = select(AssetObservation.source_key).where(
            AssetObservation.asset_id.in_(select(aliases.c.id)), AssetObservation.source == "ksc",
            AssetObservation.gone_at.is_(None),
        )
        match = or_(match, (cast(latest.c.server_id, String) + ":" + KscHost.host_id).in_(keys))
    rows = db.execute(
        select(KscHost.id, KscHost.name, KscHost.fqdn, KscHost.ip, KscHost.protection, KscHost.status,
               KscHost.agent_alive, KscHost.product, latest.c.collected_at)
        .join(latest, KscHost.snapshot_id == latest.c.id)
        .where(latest.c.position == 1, match).order_by(KscHost.id).limit(MAX_MATCHES + 1)
    ).mappings().all()
    return _matches(rows, observed="collected_at")


def _legacy_vm_query(entity: Entity, assets: Sequence[Asset]) -> Select[Any]:
    query = select(VmHost.id, VmHost.hostname, VmHost.ip)
    if entity.kind == "ip":
        if ":" in entity.value:
            # Imports preserve the original spelling and can contain invalid addresses.
            # CASE keeps the cast away from invalid rows, regardless of predicate ordering.
            address = case((func.pg_input_is_valid(VmHost.ip, "inet"), cast(VmHost.ip, INET)))
            match = address == cast(entity.value, INET)
        else:
            match = VmHost.ip == entity.value
    elif entity.kind in ("host", "domain"):
        match = func.lower(VmHost.hostname) == entity.value.lower()
    else:
        return query.where(false())
    if assets:
        aliases = asset_aliases([asset.id for asset in assets])
        keys = select(AssetObservation.source_key).where(
            AssetObservation.asset_id.in_(select(aliases.c.id)),
            AssetObservation.source == "vm", AssetObservation.gone_at.is_(None),
        )
        match = or_(match, (VmHost.hostname + "|" + VmHost.ip).in_(keys))
    return query.where(match)


def _vm_hosts(db: Session, entity: Entity) -> tuple[Sequence[RowMapping], bool]:
    assets = resolve_assets(db, entity.kind, entity.value, MAX_MATCHES + 1)
    query = _legacy_vm_query(entity, assets).order_by(VmHost.id).limit(MAX_MATCHES + 1)
    return db.execute(query).mappings().all(), len(assets) > 1


def _reverse_vm_assets(db: Session, raw: Subquery, scanner_name: str) -> Sequence[int]:
    """Resolve exact scanner names from both CVE-bearing and explicitly covered source keys."""
    # The source key is the full scanner hostname, a separator and the primary address.
    coverage_key = VmHostCoverage.source_key
    covered = select(coverage_key).where(
        func.lower(coverage_key) == scanner_name.lower() + "|" + func.lower(func.split_part(coverage_key, "|", -1)),
    )
    keys = select(raw.c.hostname + "|" + raw.c.ip).union_all(covered)
    endpoints = select(HostEndpoint.record_asset_id).where(HostEndpoint.record_asset_id.is_not(None))
    canonical = canonical_asset_links(select(AssetObservation.asset_id).where(
        AssetObservation.source == "vm", AssetObservation.gone_at.is_(None),
        AssetObservation.source_key.in_(keys), AssetObservation.asset_id.not_in(endpoints),
    ))
    return db.scalars(select(canonical.c.asset_id).where(
        canonical.c.asset_id.not_in(endpoints)).distinct().limit(2)).all()


def _vm(db: Session, entity: Entity) -> AdapterResult:
    assets = resolve_assets(db, entity.kind, entity.value, MAX_MATCHES + 1)
    legacy = _legacy_vm_query(entity, assets)
    hosts = db.execute(legacy.order_by(VmHost.id).limit(MAX_MATCHES + 1)).mappings().all()
    status, data, _ = _matches(hosts)
    if len(assets) > 1:
        return "ambiguous", data, None

    raw = legacy.subquery()
    asset_ids = {asset.id for asset in assets}
    if entity.kind in ("host", "domain"):
        asset_ids.update(_reverse_vm_assets(db, raw, entity.value))
        if len(asset_ids) > 1:
            return "ambiguous", data, None

    source_keys = select((raw.c.hostname + "|" + raw.c.ip).label("source_key"))
    host_ids = select(raw.c.id)
    scoped_to_asset = False
    if asset_ids:
        aliases = asset_aliases(list(asset_ids))
        alias_ids = select(aliases.c.id)
        linked = asset_risk_host_ids(alias_ids).subquery()  # type: ignore[no-untyped-call]
        linked_ids = select(linked.c.id)
        linked_keys = select(AssetObservation.source_key).where(
            AssetObservation.asset_id.in_(alias_ids), AssetObservation.source == "vm",
            AssetObservation.gone_at.is_(None),
        )
        covered_keys = select(VmHostCoverage.source_key).where(VmHostCoverage.source_key.in_(linked_keys))
        scoped_to_asset = bool(db.scalar(select(linked_ids.exists() | covered_keys.exists())))
        if scoped_to_asset:
            # Even a collision beyond the display limit must keep the result ambiguous.
            if hosts and db.scalar(select(legacy.where(VmHost.id.not_in(linked_ids)).exists())):
                return "ambiguous", data, None
            host_ids = linked_ids
            source_keys = linked_keys
            if not hosts:
                hosts = db.execute(select(RiskHost.id, RiskHost.hostname, RiskHost.ip)
                                   .where(RiskHost.id.in_(linked_ids)).order_by(RiskHost.id)
                                   .limit(MAX_MATCHES + 1)).mappings().all()
                _, data, _ = _matches(hosts)
    if not scoped_to_asset and status != "ok":
        return status, data, None

    # The importer creates VmHost rows for CVE-bearing hosts only. Every live selected
    # source key, including package-only observations, must have explicit CVE coverage.
    selected_keys = source_keys.subquery()
    coverage_at, missing = db.execute(select(
        func.max(VmHostCoverage.observed_at), func.count().filter(VmHostCoverage.source_key.is_(None)),
    ).select_from(selected_keys).outerjoin(
        VmHostCoverage, VmHostCoverage.source_key == selected_keys.c.source_key,
    )).one()
    covered = coverage_at is not None and missing == 0
    scan_at = None
    if scoped_to_asset and hosts and hosts[0]["id"] < 0 and coverage_at is None:
        # Only the independent SBOM contributed. A mixed summary has no common scan clock.
        scan_at = db.scalar(select(HostSbomScan.scan_at).where(
            HostSbomScan.asset_id.in_(asset_ids), HostSbomScan.status == "ready", HostSbomScan.checked > 0,
        ))
    summary, findings, truncated = risk_summary(db, host_ids, MAX_MATCHES, covered, scan_at)
    data.update(matches=data.get("matches", []), summary=summary, vulnerabilities=findings,
                truncated=bool(data.get("truncated")) or truncated)
    observed_at = coverage_at or scan_at
    return "ok", data, as_aware_utc(observed_at) if observed_at else None


def _attack(db: Session, entity: Entity) -> AdapterResult:
    hosts, ambiguous = _vm_hosts(db, entity)
    if ambiguous or len(hosts) != 1:
        # The ATT&CK scope does not include the VM host records themselves.
        return ("ambiguous" if ambiguous or hosts else "not_found"), {}, None
    rows = db.execute(
        select(VmRefAttack.technique_id, VmRefAttack.cve_id, VmRefAttack.mapping_type)
        .join(VmHostCve, VmHostCve.cve_id == VmRefAttack.cve_id)
        .where(VmHostCve.host_id == hosts[0]["id"])
        .order_by(VmRefAttack.technique_id, VmRefAttack.cve_id).limit(MAX_MATCHES + 1)
    ).mappings().all()
    if not rows:
        return "not_found", {}, None
    return "ok", {
        "matches": [dict(row) for row in rows[:MAX_MATCHES]],
        "truncated": len(rows) > MAX_MATCHES,
    }, None


def _exposure(db: Session, entity: Entity) -> AdapterResult:
    return exposure(db, entity.kind, entity.value)


ADAPTERS: dict[Source, tuple[ColumnElement[bool], Callable[[Session, Entity], AdapterResult]]] = {
    "exposure": (select(1).exists(), _exposure),
    "assets": (select(Asset.id).where(Asset.merged_into.is_(None)).exists(), _assets),
    "accounts": (select(AssetUser.id).where(AssetUser.merged_into.is_(None)).exists(), _accounts),
    "av": (select(KscSnapshot.id).exists(), _av),
    "vm": (select(VmHost.id).exists() | select(sbom_risk_hosts.c.id).exists()
           | select(VmHostCoverage.source_key).exists(), _vm),
    "attack": (select(VmRefAttack.cve_id).exists() & select(VmHost.id).exists(), _attack),
}


def enrich(db: Session, payload: EnrichmentRequest, scopes: frozenset[str]) -> list[EnrichmentResult]:
    if "vm" in scopes and "vm" in payload.sources:
        # MaxPatrol replaces host IDs, coverage and findings in one commit. Start the
        # snapshot before any source/identity query, without altering the caller's transaction.
        engine = db.get_bind().engine.execution_options(isolation_level="REPEATABLE READ", postgresql_readonly=True)
        with Session(engine, autoflush=False) as snapshot:
            return _read_enrichment(snapshot, payload, scopes, snapshot.begin())
    return _read_enrichment(db, payload, scopes)


def _read_enrichment(
    db: Session, payload: EnrichmentRequest, scopes: frozenset[str], snapshot: SessionTransaction | None = None,
) -> list[EnrichmentResult]:
    results = []
    lost_snapshot = False
    available: dict[Source, bool] = {}
    for entity in payload.entities:
        for source in dict.fromkeys(payload.sources):
            result = EnrichmentResult(entity=entity, source=source, status="not_configured", fetched_at=utcnow())
            if source in scopes and lost_snapshot:
                result.status, result.error = "error", "source query failed"
            elif source in scopes:
                exists, adapter = ADAPTERS[source]
                try:
                    with db.begin_nested() if snapshot is not None else nullcontext():
                        if source not in available:
                            available[source] = bool(db.scalar(select(exists)))
                        if available[source]:
                            result.status, result.data, result.observed_at = adapter(db, entity)
                            if result.status == "error":
                                result.error = "source unavailable"
                except (SQLAlchemyError, OwnerDataError, AssetDataError, RiskSettingsError) as exc:
                    if snapshot is None:
                        db.rollback()
                        available.clear()
                    else:
                        # The savepoint contains recoverable errors. Losing the outer transaction
                        # or its physical connection makes further reads of this snapshot impossible.
                        lost_snapshot = (not snapshot.is_active or isinstance(exc, PendingRollbackError)
                                         or isinstance(exc, DBAPIError) and exc.connection_invalidated)
                    result.status, result.data, result.observed_at = "error", {}, None
                    result.error = "source query failed"
            results.append(result)
    return results
