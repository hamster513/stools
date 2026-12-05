"""TheWASP software search over locally imported KSC inventories."""
from __future__ import annotations

import re
from collections.abc import Collection
from datetime import datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, Field, model_validator
from sqlalchemy import ColumnElement, Select, String, and_, cast, func, literal, or_, select, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, load_only

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services import software_catalog
from api.modules.ksc.models import KscConnection, KscHost, KscSnapshot
from api.modules.ksc.software_models import KscSoftwareInventory
from api.modules.vm.services.software import latest_snapshot_ids
from api.routers.irp_assets import asset_summary, canonical_asset_links
from api.routers.irp_owners import OwnerDataError, owners_for_assets

MAX_VERSIONS = 20


class SoftwareSearchFilter(BaseModel):
    vendor_key: str = Field(max_length=512)
    product_key: str = Field(min_length=1, max_length=512)
    version_op: Literal["lt", "gt", "eq"] | None = None
    version_value: str | None = Field(default=None, max_length=512)

    @model_validator(mode="after")
    def validate_version(self) -> Self:
        if (self.version_op is None) != (self.version_value is None):
            raise ValueError("Provide both version_op and version_value")
        if self.version_value is not None:
            value = self.version_value.strip()
            if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value):
                raise ValueError("version_value must contain numbers separated by dots")
            self.version_value = value
        return self


class AssetSearchRequest(BaseModel):
    software: SoftwareSearchFilter
    limit: int = Field(default=200, strict=True, ge=1, le=200)
    offset: int = Field(default=0, strict=True, ge=0)


class SearchAsset(BaseModel):
    id: str
    name: str
    fqdn: str
    ip: str


class ObservedVersion(BaseModel):
    version: str
    observed_at: datetime


class ObservedSoftware(BaseModel):
    vendor_key: str
    product_key: str
    versions: list[ObservedVersion] = Field(default_factory=list)
    truncated: bool = False


class AssetSearchRow(BaseModel):
    asset: SearchAsset
    software: ObservedSoftware
    observed_at: datetime
    owners: list[dict[str, object]] = Field(default_factory=list)


class AssetSearchResponse(BaseModel):
    contract_version: Literal["1.1"] = "1.1"
    status: Literal["ok", "not_configured", "error"]
    total: int | None = None
    truncated: bool = False
    uncomparable_total: int | None = None
    unresolved_total: int | None = None
    results: list[AssetSearchRow] = Field(default_factory=list)
    error: str | None = None


def _inventory_ready() -> ColumnElement[bool]:
    snapshot = KscSnapshot
    inventory = KscSoftwareInventory
    hosts_exist = select(KscHost.id).where(KscHost.snapshot_id == snapshot.id).exists()
    failed_inventory = select(inventory.id).where(
        inventory.snapshot_id == snapshot.id, inventory.status != "complete",
    ).exists()
    # The catalog counter includes complete inventories even when they list no software.
    # An imported snapshot with zero hosts has no inventory rows to count.
    zero_hosts = and_(snapshot.hosts == 0, snapshot.analyzer_version != "", ~hosts_exist)
    unusable = select(snapshot.id).where(
        snapshot.id.in_(latest_snapshot_ids()),  # type: ignore[no-untyped-call]
        or_(
            snapshot.catalog_inventory_count < snapshot.hosts,
            failed_inventory,
            and_(snapshot.catalog_inventory_count == 0, ~zero_hosts),
        ),
    ).exists()
    has_online_snapshot = select(snapshot.id).where(
        snapshot.server_id == KscConnection.server_id, snapshot.source == "online",
    ).exists()
    missing_online = select(KscConnection.id).where(~has_online_snapshot).exists()
    return and_(select(snapshot.id).exists(), ~missing_online, ~unusable)


def _search_query(payload: AssetSearchRequest) -> Select[Any]:
    software = payload.software
    catalog = software_catalog._catalog(  # type: ignore[no-untyped-call]
        (software.vendor_key, software.product_key),
    )
    catalog_hosts = software_catalog._host_rows(catalog.subquery())  # type: ignore[no-untyped-call]
    hosts = catalog_hosts.c
    observation = AssetObservation
    source_key = cast(hosts.server_id, String) + ":" + hosts.host_id
    linked_hosts = (
        select(
            observation.asset_id.label("origin_id"),
            hosts.server_id, hosts.host_id, hosts.version, hosts.collected_at,
        )
        .select_from(catalog_hosts)
        .outerjoin(observation, and_(
            observation.source == "ksc",
            observation.source_key == source_key,
            observation.gone_at.is_(None),
        ))
        .cte("linked_software_hosts")
    )
    host = linked_hosts.c
    origin_ids = select(host.origin_id).where(host.origin_id.is_not(None)).distinct()
    canonical = canonical_asset_links(origin_ids)
    installations = (
        select(canonical.c.asset_id, host.server_id, host.host_id, host.version, host.collected_at)
        .select_from(linked_hosts)
        .outerjoin(canonical, canonical.c.origin_id == host.origin_id)
        .cte("installations")
    )
    installed = installations.c
    matching = software_catalog._version_range(  # type: ignore[no-untyped-call]
        select(installations), installed.version, software.version_op, software.version_value,
    ).cte("matching_installations")
    matches = matching.c
    uncomparable: ColumnElement[int] = literal(0)
    if software.version_op is not None:
        version_key = software_catalog._version_key(installed.version)  # type: ignore[no-untyped-call]
        uncomparable = select(func.count(func.distinct(installed.asset_id))).where(
            version_key.is_(None),
        ).scalar_subquery()

    # Read counts and page in one statement so concurrent snapshot imports cannot split them.
    totals = select(
        _inventory_ready().label("ready"),
        func.count(func.distinct(matches.asset_id)).label("total"),
        func.count(func.distinct(tuple_(matches.server_id, matches.host_id))).filter(
            matches.asset_id.is_(None),
        ).label("unresolved_total"),
        uncomparable.label("uncomparable_total"),
    ).select_from(matching).cte("software_search_totals")
    page = (
        select(Asset.id)
        .join(matching, matches.asset_id == Asset.id)
        .group_by(Asset.id)
        .order_by(Asset.name, Asset.id)
        .limit(payload.limit)
        .offset(min(payload.offset, 2**63 - 1))
        .cte("software_search_page")
    )
    versions = select(
        matches.asset_id, matches.version, func.max(matches.collected_at).label("observed_at"),
    ).join(page, matches.asset_id == page.c.id).group_by(
        matches.asset_id, matches.version,
    ).subquery()
    version = versions.c
    ranked = select(
        versions,
        func.row_number().over(
            partition_by=version.asset_id, order_by=(version.observed_at.desc(), version.version),
        ).label("position"),
    ).subquery()
    ranked_version = ranked.c
    return (
        select(totals, Asset, ranked_version.version, ranked_version.observed_at, ranked_version.position)
        .select_from(totals)
        .outerjoin(ranked, and_(totals.c.ready, ranked_version.position <= MAX_VERSIONS + 1))
        .outerjoin(Asset, Asset.id == ranked_version.asset_id)
        .options(load_only(Asset.id, Asset.name, Asset.fqdn, Asset.ip))
        .order_by(Asset.name, Asset.id, ranked_version.position)
    )


def search_assets(
    db: Session, payload: AssetSearchRequest, scopes: Collection[str],
) -> AssetSearchResponse:
    if "software" not in scopes:
        return AssetSearchResponse(status="not_configured")

    try:
        rows = db.execute(_search_query(payload)).all()
    except SQLAlchemyError:
        return AssetSearchResponse(status="error", error="software source query failed")
    ready, total, unresolved, uncomparable = rows[0][:4]
    if not ready:
        return AssetSearchResponse(status="error", error="software inventory unavailable")

    by_asset: dict[int, AssetSearchRow] = {}
    for _, _, _, _, asset, version, observed_at, position in rows:
        if asset is None:
            continue
        if asset.id not in by_asset:
            by_asset[asset.id] = AssetSearchRow(
                asset=SearchAsset.model_validate(asset_summary(asset)),
                software=ObservedSoftware(
                    vendor_key=payload.software.vendor_key, product_key=payload.software.product_key,
                ),
                observed_at=observed_at,
            )
        software = by_asset[asset.id].software
        if position > MAX_VERSIONS:
            software.truncated = True
        else:
            software.versions.append(ObservedVersion(version=version, observed_at=observed_at))

    if "owners" in scopes and by_asset:
        try:
            owners = owners_for_assets(db, list(by_asset))
        except (OwnerDataError, SQLAlchemyError):
            return AssetSearchResponse(status="error", error="owners source query failed")
        for asset_id, result in by_asset.items():
            result.owners = owners.get(asset_id, [])

    return AssetSearchResponse(
        status="ok",
        total=total,
        truncated=payload.offset + len(by_asset) < total,
        uncomparable_total=uncomparable,
        unresolved_total=unresolved,
        results=list(by_asset.values()),
    )
