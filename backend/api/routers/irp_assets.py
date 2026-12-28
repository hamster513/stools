"""Canonical host identity shared by the read-only TheWASP adapters."""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sqlalchemy import Select, case, cast, func, literal, or_, select, true, union_all
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql import Subquery

from api.modules.assets.core.matching import normalize_ip
from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services.topology import identity_exclusions
from api.modules.assets.topology_models import HostEndpoint


class AssetDataError(ValueError):
    """An asset contains invalid stored address data."""


def _inet(value: Any) -> Any:
    # Guard casts inside CASE: PostgreSQL may reorder independent predicates.
    value = func.btrim(value)
    return case((
        (func.strpos(value, '/') == 0) & (func.strpos(value, '%') == 0)
        & func.pg_input_is_valid(value, 'inet'), cast(value, INET),
    ))


def _array_ips(values: Any) -> Any:
    array = case((func.jsonb_typeof(values) == 'array', values), else_=literal([], type_=JSONB))
    return func.jsonb_array_elements_text(array).table_valued('value').lateral()


def canonical_asset_links(origin_ids: Select[Any] | Sequence[int]) -> Subquery:
    """Map known origins to terminal live assets. UNION also terminates broken cycles."""
    chain = select(Asset.id.label("origin_id"), Asset.id, Asset.merged_into).where(
        Asset.id.in_(origin_ids),
    ).cte(recursive=True)
    parent = aliased(Asset)
    chain = chain.union(select(chain.c.origin_id, parent.id, parent.merged_into).join(
        parent, parent.id == chain.c.merged_into,
    ))
    return select(chain.c.origin_id, chain.c.id.label("asset_id")).where(
        chain.c.merged_into.is_(None),
    ).subquery()


def asset_aliases(asset_ids: Sequence[int]) -> Subquery:
    """Reverse merge lineage, restricted to requested live assets."""
    chain = select(Asset.id.label("asset_id"), Asset.id).where(
        Asset.id.in_(asset_ids), Asset.merged_into.is_(None),
    ).cte(recursive=True)
    child = aliased(Asset)
    chain = chain.union(select(chain.c.asset_id, child.id).join(child, child.merged_into == chain.c.id))
    return select(chain.c.asset_id, chain.c.id).subquery()


def _ip_asset_matches(addresses: Sequence[str]) -> Subquery:
    requested = select(func.unnest(cast(list(addresses), ARRAY(INET))).label("ip")).cte()
    endpoint_ip = select(1).where(_inet(HostEndpoint.address) == requested.c.ip).exists()
    wanted = select(requested.c.ip).where(~endpoint_ip).cte()
    preserved = _array_ips(Asset.preserved_ips)
    observed_ips = _array_ips(AssetObservation.ips)
    stored = select(wanted.c.ip, Asset.id.label("origin_id")).select_from(Asset).where(Asset.merged_into.is_(None))
    observed = select(wanted.c.ip, AssetObservation.asset_id.label("origin_id")).select_from(
        AssetObservation,
    ).where(AssetObservation.gone_at.is_(None))
    hits = union_all(
        stored.join(wanted, _inet(Asset.ip) == wanted.c.ip),
        stored.join(preserved, true()).join(wanted, _inet(preserved.c.value) == wanted.c.ip),
        observed.join(wanted, _inet(AssetObservation.ip) == wanted.c.ip),
        observed.join(observed_ips, true()).join(wanted, _inet(observed_ips.c.value) == wanted.c.ip),
    ).cte()
    origin_is_endpoint = select(1).where(HostEndpoint.record_asset_id == hits.c.origin_id).exists()
    canonical = canonical_asset_links(select(hits.c.origin_id).where(~origin_is_endpoint))
    canonical_is_endpoint = select(1).where(HostEndpoint.record_asset_id == canonical.c.asset_id).exists()
    return select(hits.c.ip, canonical.c.asset_id).join(
        canonical, canonical.c.origin_id == hits.c.origin_id,
    ).where(~canonical_is_endpoint).distinct().subquery()


def resolve_ip_assets(db: Session, addresses: Sequence[str]) -> dict[str, list[Asset]]:
    """Resolve a bounded batch of exact addresses and retain the address for each match."""
    if not addresses:
        return {}
    matches = _ip_asset_matches(addresses)
    result: dict[str, list[Asset]] = {}
    for address, asset in db.execute(select(func.host(matches.c.ip), Asset).join(
        Asset, Asset.id == matches.c.asset_id,
    ).order_by(matches.c.ip, Asset.id)):
        result.setdefault(normalize_ip(address), []).append(asset)
    return result


def resolve_assets(
    db: Session, kind: str, value: str, limit: int = 21, *, include_endpoints: bool = False,
) -> list[Asset]:
    """Resolve ordinary identity, with an opt-in for exposure to look up named endpoint records."""
    value = value.strip().lower()
    if kind == 'ip':
        if '%' in value or not (address := normalize_ip(value)):
            return []
        matches = _ip_asset_matches([address])
        return list(db.scalars(select(Asset).join(matches, matches.c.asset_id == Asset.id)
                               .order_by(Asset.id).limit(limit)))
    if kind not in {"host", "domain"}:
        return []
    obs = AssetObservation
    observed = select(obs.asset_id).where(
        obs.gone_at.is_(None), or_(func.lower(obs.name) == value, func.lower(obs.fqdn) == value),
    )
    origins = select(Asset.id).where(or_(
        func.lower(Asset.name_key) == value, func.lower(Asset.name) == value,
        func.lower(Asset.fqdn) == value, Asset.id.in_(observed),
    ))
    result = select(Asset)
    if not include_endpoints:
        endpoint_record = select(1).where(HostEndpoint.record_asset_id == Asset.id).exists()
        origins = origins.where(~endpoint_record)
        result = result.where(~endpoint_record)
    canonical = canonical_asset_links(origins)
    return list(db.scalars(result.where(Asset.id.in_(select(canonical.c.asset_id)))
                           .order_by(Asset.id).limit(limit)))


def addresses_for_assets(db: Session, assets: Sequence[Asset]) -> dict[int, list[str]]:
    candidates = {}
    for asset in assets:
        if not isinstance(asset.preserved_ips, list):
            raise AssetDataError("invalid preserved address list")
        candidates[asset.id] = [asset.ip, *asset.preserved_ips]
    if not candidates:
        return {}

    endpoint_addresses, endpoint_records = identity_exclusions(db)
    excluded = {normalize_ip(address) for address in endpoint_addresses}
    aliases = asset_aliases(list(candidates))
    observations = db.execute(select(aliases.c.asset_id, AssetObservation.ip, AssetObservation.ips)
                              .join(AssetObservation, AssetObservation.asset_id == aliases.c.id)
                              .where(AssetObservation.gone_at.is_(None),
                                     aliases.c.id.not_in(endpoint_records)).order_by(AssetObservation.id))
    for asset_id, address, ips in observations:
        candidates[asset_id].extend([address, *(ips if isinstance(ips, list) else [])])
    result = {}
    for asset_id, values in candidates.items():
        result[asset_id] = list(dict.fromkeys(
            normalized for value in values
            if isinstance(value, str) and '%' not in value
            and (normalized := normalize_ip(value)) and normalized not in excluded
        ))
    return result


def asset_summary(asset: Asset) -> dict[str, str]:
    return {'id': str(asset.id), 'name': asset.name, 'fqdn': asset.fqdn, 'ip': asset.ip}
