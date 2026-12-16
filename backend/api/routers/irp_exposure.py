"""Project local topology and current NetTrace publications for TheWASP."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address
from itertools import batched
from typing import Any, Literal

from sqlalchemy import or_, select, text, tuple_
from sqlalchemy.orm import Session

from api.modules.assets.core.matching import normalize_ip
from api.modules.assets.models import Asset
from api.modules.assets.topology_models import HostEndpoint, HostLinkMember
from api.modules.radar.models import NettraceConfig, NettraceSnapshot
from api.modules.radar.nettrace_service import connection_ready, saved_snapshot
from api.modules.radar.paths import port_ranges
from api.routers.irp_assets import (
    addresses_for_assets,
    asset_summary,
    resolve_assets,
    resolve_ip_assets,
)
from api.timeutil import as_aware_utc

LIMIT = 20
# NetTrace import bounds the roster to 1000 devices and the snapshot to 64 MiB.
DEVICE_LIMIT = 1000
TOPOLOGY_LIMIT = 2100
TARGET_BATCH_SIZE = 128
ROLE_PRIORITY = {"nat_target": 0, "vip_member": 1, "direct": 2}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

ExposureStatus = Literal["ok", "not_found", "not_configured", "ambiguous", "error"]


class UnusableSnapshot(ValueError):
    pass


@dataclass
class Candidates:
    hosts: dict[int, dict[str, str]] = field(default_factory=dict)
    direct: set[int] = field(default_factory=set)
    groups: dict[int, set[int]] = field(default_factory=dict)
    unknown: set[str] = field(default_factory=set)
    observed_at: datetime | None = None
    truncated: bool = False

    def add_host(self, asset: Asset, role: str) -> None:
        previous = self.hosts.get(asset.id)
        if previous is None or ROLE_PRIORITY[previous["role"]] < ROLE_PRIORITY[role]:
            self.hosts[asset.id] = {**asset_summary(asset), "role": role}
        if asset.last_seen is not None:
            self.observed_at = max(filter(None, (self.observed_at, as_aware_utc(asset.last_seen))))

    def ambiguous(self) -> bool:
        # Assets shared by related topology records connect their candidate groups.
        components = [{asset_id} for asset_id in self.direct]
        for group in self.groups.values():
            related = [component for component in components if group & component]
            components = [component for component in components if component not in related]
            components.append(group.union(*related))
        return len(components) + len(self.unknown) > 1


def _endpoints(db: Session, addresses: set[str], asset_ids: set[int]) -> list[HostEndpoint]:
    return list(db.scalars(select(HostEndpoint).where(
        HostEndpoint.kind.in_(("nat", "vip")),
        or_(HostEndpoint.address.in_(addresses), HostEndpoint.record_asset_id.in_(asset_ids),
            (HostEndpoint.kind == "nat") & HostEndpoint.target_ip.in_(addresses)),
    ).order_by(HostEndpoint.id).limit(TOPOLOGY_LIMIT + 1)))


def _reverse_addresses(db: Session, asset_ids: set[int]) -> set[str]:
    if not asset_ids:
        return set()
    memberships = select(HostLinkMember.group_id).where(HostLinkMember.asset_id.in_(asset_ids))
    endpoints = db.scalars(select(HostEndpoint).where(or_(
        (HostEndpoint.kind == "vip") & HostEndpoint.group_id.in_(memberships),
        (HostEndpoint.kind == "nat") & HostEndpoint.target_host_id.in_(asset_ids),
    )).order_by(HostEndpoint.id).limit(TOPOLOGY_LIMIT + 1)).all()
    if len(endpoints) > TOPOLOGY_LIMIT:
        raise UnusableSnapshot()
    return {row.address if row.kind == "vip" else row.target_ip for row in endpoints} - {""}


def _add_targets(db: Session, result: Candidates, assets: list[Asset], endpoints: list[HostEndpoint],
                 direct_role: str) -> None:
    records = {row.record_asset_id for row in endpoints}
    for asset in assets:
        if asset.id not in records:
            result.direct.add(asset.id)
            result.add_host(asset, direct_role)
    result.truncated |= len(assets) > LIMIT

    vip_targets = {
        (row.group_id, row.target_ip) for row in endpoints if row.kind == "nat" and row.target_host_id is None
    }
    vip_groups = {row.group_id for row in endpoints if row.kind == "vip"}
    if vip_targets:
        vip_groups.update(db.scalars(select(HostEndpoint.group_id).where(
            HostEndpoint.kind == "vip", tuple_(HostEndpoint.group_id, HostEndpoint.address).in_(vip_targets),
        )))
    nat_targets = {
        (row.group_id, row.target_host_id)
        for row in endpoints if row.kind == "nat" and row.target_host_id is not None
    }
    for endpoint in endpoints:
        result.groups.setdefault(endpoint.group_id, set())
    if not (vip_groups or nat_targets):
        return

    members = db.execute(select(HostLinkMember.group_id, Asset).join(
        Asset, Asset.id == HostLinkMember.asset_id,
    ).where(Asset.merged_into.is_(None), or_(
        HostLinkMember.group_id.in_(vip_groups),
        tuple_(HostLinkMember.group_id, HostLinkMember.asset_id).in_(nat_targets),
    )))
    for group_id, asset in members:
        result.groups[group_id].add(asset.id)
        result.add_host(asset, "vip_member" if group_id in vip_groups else "nat_target")


def _publication_topology(
    db: Session, addresses: tuple[str, ...],
) -> Iterator[tuple[tuple[str, ...], list[HostEndpoint]]]:
    endpoints = _endpoints(db, set(addresses), set())
    if len(endpoints) <= TOPOLOGY_LIMIT:
        yield addresses, endpoints
        return
    if len(addresses) == 1:
        raise UnusableSnapshot()
    # Split the topology read so one large batch cannot consume another target's allowance.
    midpoint = len(addresses) // 2
    yield from _publication_topology(db, addresses[:midpoint])
    yield from _publication_topology(db, addresses[midpoint:])


def _add_publication_targets(db: Session, result: Candidates, addresses: set[str]) -> None:
    for batch in batched(sorted(addresses), TARGET_BATCH_SIZE):
        matches = resolve_ip_assets(db, batch)
        # IP resolution excludes endpoint records, so topology uses address and NAT target IP.
        for targets, endpoints in _publication_topology(db, batch):
            assets = {asset.id: asset for address in targets for asset in matches.get(address, ())}
            _add_targets(db, result, list(assets.values()), endpoints, "nat_target")
            if len(result.unknown) < 2:
                linked = {row.address for row in endpoints}
                linked.update(row.target_ip for row in endpoints if row.kind == "nat")
                unknown = set(targets) - matches.keys() - linked
                result.unknown.update(sorted(unknown)[:2 - len(result.unknown)])


def _publication_name(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    name = value.strip().rstrip(".").lower()
    if len(name) <= 253 and all(DNS_LABEL.fullmatch(label) for label in name.split(".")):
        return name
    return None


def _publication_view(address: str, name: str | None, row: dict[str, Any], seen: datetime) -> dict[str, Any]:
    protocol = row["protocol"].lower()
    if protocol not in {"tcp", "udp", "sctp", "any", "icmp", "icmpv6", "gre", "esp", "ah"}:
        raise UnusableSnapshot()
    ranges = sorted(set(port_ranges(row["ports"]) or ()))
    if not ranges and row["ports"] and protocol in {"tcp", "udp", "sctp", "any"}:
        raise UnusableSnapshot()
    merged: list[tuple[int, int]] = []
    for low, high in ranges:
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    port = merged[0][0] if len(merged) == 1 and merged[0][0] == merged[0][1] else None
    ports = ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in merged)
    return {
        "address": address, "name": name, "port": port, "ports": ports, "protocol": protocol,
        "source": "radar_nettrace", "seen_at": as_aware_utc(seen).isoformat().replace("+00:00", "Z"),
    }


# Validate the roster and filter matching rows in one statement so the two
# reads see the same current snapshot even during inventory cleanup.
PUBLICATIONS = text("""
WITH devices AS MATERIALIZED (
    SELECT id, document #>> '{publications_meta,status}' AS status,
           document #> '{publications_meta,total}' AS total,
           document->'publications' AS publications, document->'interfaces' AS interfaces
    FROM radar_nettrace_device WHERE snapshot_id = :snapshot_id
    ORDER BY id LIMIT :device_limit
), roster AS (
    SELECT count(*) = :device_count AND coalesce(bool_and(
        status IS NOT DISTINCT FROM 'ok'
        AND CASE WHEN jsonb_typeof(publications) = 'array' THEN
            (total IS NULL OR total = to_jsonb(jsonb_array_length(publications)))
            AND NOT EXISTS (
                SELECT FROM jsonb_array_elements(publications) AS p(value)
                WHERE jsonb_typeof(p.value->'external') IS DISTINCT FROM 'string'
                   OR jsonb_typeof(p.value->'internal') IS DISTINCT FROM 'string'
                   OR jsonb_typeof(p.value->'ports') IS DISTINCT FROM 'string'
                   OR jsonb_typeof(p.value->'protocol') IS DISTINCT FROM 'string'
                   OR (p.value ? 'ingress_interface' AND jsonb_typeof(p.value->'ingress_interface') <> 'string')
            )
        ELSE false END
        AND CASE
            WHEN interfaces IS NULL OR interfaces = 'null'::jsonb THEN true
            WHEN jsonb_typeof(interfaces) = 'array' THEN NOT EXISTS (
                SELECT FROM jsonb_array_elements(interfaces) AS iface(value)
                WHERE jsonb_typeof(iface.value) <> 'object'
            )
            ELSE false
        END
    ), true) AS valid FROM devices
)
SELECT roster.valid, match.external, match.internal, match.name, match.protocol, match.ports, match.internet
FROM roster
LEFT JOIN LATERAL (
    SELECT host(ips.external) AS external, host(ips.internal) AS internal, p.value->>'name' AS name,
           p.value->>'protocol' AS protocol, p.value->>'ports' AS ports,
           EXISTS (
               SELECT FROM jsonb_array_elements(
                   CASE WHEN jsonb_typeof(d.interfaces) = 'array' THEN d.interfaces ELSE '[]'::jsonb END
               ) AS iface(value)
               WHERE iface.value->>'zone_class' = 'internet'
                 AND jsonb_typeof(iface.value->'name') = 'string'
                 AND (iface.value->>'name') ~ '[^[:space:]]'
                 AND (p.value->>'ingress_interface') ~ '[^[:space:]]'
                 AND iface.value->>'name' = p.value->>'ingress_interface'
           ) AS internet
    FROM devices d
    CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(d.publications) = 'array' THEN d.publications ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS p(value, position)
    CROSS JOIN LATERAL (
        SELECT btrim(p.value->>'external') AS external, btrim(p.value->>'internal') AS internal
    ) AS raw
    CROSS JOIN LATERAL (
        SELECT CASE WHEN pg_input_is_valid(raw.external, 'inet') THEN CAST(raw.external AS inet) END AS external,
               CASE WHEN pg_input_is_valid(raw.internal, 'inet') THEN CAST(raw.internal AS inet) END AS internal
    ) AS parsed
    CROSS JOIN LATERAL (
        SELECT CASE WHEN masklen(parsed.external) = CASE family(parsed.external) WHEN 4 THEN 32 ELSE 128 END
                    THEN parsed.external END AS external,
               CASE WHEN masklen(parsed.internal) = CASE family(parsed.internal) WHEN 4 THEN 32 ELSE 128 END
                    THEN parsed.internal END AS internal
    ) AS ips
    WHERE roster.valid AND ips.external IS NOT NULL AND (
           :all_publications OR ips.external = ANY(CAST(:outside AS inet[]))
        OR ips.internal = ANY(CAST(:inside AS inet[]))
        OR lower(rtrim(btrim(p.value->>'name'), '.')) = :name
    )
    ORDER BY d.id, p.position
) AS match ON true
""")


def _publication_rows(
    db: Session, snapshot: NettraceSnapshot, outside: set[str], inside: set[str], name: str | None,
    *, all_publications: bool = False,
) -> Iterator[dict[str, Any]]:
    if not 0 <= snapshot.device_count <= DEVICE_LIMIT:
        raise UnusableSnapshot()
    params = {
        "snapshot_id": snapshot.id, "device_count": snapshot.device_count, "device_limit": DEVICE_LIMIT + 1,
        "outside": sorted(outside), "inside": sorted(inside), "name": name, "all_publications": all_publications,
    }
    rows = db.execute(PUBLICATIONS.execution_options(yield_per=32), params).mappings()
    for row in rows:
        if not row["valid"]:
            raise UnusableSnapshot()
        if row["external"] is not None:
            yield dict(row)

PublicationLookup = Callable[[set[str], set[str], str | None], Iterator[dict[str, Any]]]


def exposure(db: Session, kind: str, value: str, *, lookup: PublicationLookup | None = None,
             ) -> tuple[ExposureStatus, dict[str, Any], datetime | None]:
    if kind not in {"ip", "host", "domain"}:
        return "not_configured", {}, None

    value = value.strip().lower()
    if kind != "ip":
        value = value.rstrip(".")
    config = db.get(NettraceConfig, 1)
    snapshot = saved_snapshot(db, config)
    if snapshot is None and connection_ready(config):
        return "error", {}, None
    if snapshot is not None and not isinstance(snapshot.snapshot_set, dict):
        return "error", {}, None

    assets = resolve_assets(db, kind, value, include_endpoints=True)
    asset_ids = {asset.id for asset in assets}
    addresses = {value} if kind == "ip" else set()
    for address_list in addresses_for_assets(db, assets).values():
        addresses.update(address_list)
    endpoints = _endpoints(db, addresses, asset_ids)
    if len(endpoints) > TOPOLOGY_LIMIT:
        return "error", {}, None
    records = {row.record_asset_id for row in endpoints}
    candidates = Candidates()
    _add_targets(db, candidates, assets, endpoints, "direct")
    publications: list[dict[str, Any]] = []
    published = None
    known = bool(assets or endpoints)

    if snapshot is not None:
        try:
            outside = addresses | {row.address for row in endpoints}
            inside = outside | _reverse_addresses(db, asset_ids - records)
            displayed_keys = set()
            target_ips = set()
            requested_name = _publication_name(value) if kind != "ip" else None
            rows = (lookup(outside, inside, requested_name) if lookup is not None
                    else _publication_rows(db, snapshot, outside, inside, requested_name))
            for row in rows:
                external, internal = row["external"], row["internal"]
                name = _publication_name(row["name"])
                view = _publication_view(external, name, row, snapshot.collected_at)
                known = True
                address = ip_address(external)
                if row["internet"] and address.is_global and not address.is_multicast:
                    published = True
                key = (external, name, view["protocol"], view["ports"])
                if key not in displayed_keys:
                    if len(publications) < LIMIT:
                        displayed_keys.add(key)
                        publications.append(view)
                    else:
                        candidates.truncated = True
                if internal:
                    target_ips.add(normalize_ip(internal))
            _add_publication_targets(db, candidates, target_ips)
        except UnusableSnapshot:
            return "error", {}, None

    if not known:
        return "not_found", {}, None
    hosts = sorted(candidates.hosts.items())
    return (
        "ambiguous" if candidates.ambiguous() else "ok",
        {"published": published, "hosts": [row for _, row in hosts[:LIMIT]], "publications": publications,
         "truncated": candidates.truncated or len(hosts) > LIMIT},
        snapshot.collected_at if snapshot is not None else candidates.observed_at,
    )
