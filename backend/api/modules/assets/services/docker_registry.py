"""Derived Docker networks; no writes to the corporate network registry."""
import ipaddress
from collections import defaultdict

from sqlalchemy import Text, cast, or_, select
from sqlalchemy.orm import Session, load_only

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services.docker_networks import (
    FIRST,
    LAST,
    candidate_networks,
    docker_evidence,
)

# A cheap SQL prefilter; the shared IP parser checks the exact range and validity.
PREFIX = r'172\.(1[7-9]|2[0-9]|3[01])\.'


def eligible(cidr: str) -> bool:
    net = ipaddress.ip_network(cidr)
    return net.version == 4 and net.prefixlen >= 16 and FIRST <= net.network_address <= net.broadcast_address <= LAST


def registry_hosts(db: Session, cidrs: list[str] | None = None) -> dict[str, list[dict]]:
    """Each canonical host occurs once per CIDR; source evidence is checked in batches."""
    nets = {c: ipaddress.ip_network(c) for c in cidrs or [] if eligible(c)}
    if cidrs is not None and not nets:
        return {}
    o = AssetObservation
    observed = select(o.asset_id).where(o.gone_at.is_(None), or_(
        o.ip.op('~')('^' + PREFIX), cast(o.ips, Text).op('~')('"' + PREFIX),
    ))
    assets = db.scalars(select(Asset).where(Asset.merged_into.is_(None), or_(
        Asset.ip.op('~')('^' + PREFIX), cast(Asset.preserved_ips, Text).op('~')('"' + PREFIX), Asset.id.in_(observed),
    )).options(load_only(Asset.id, Asset.name, Asset.fqdn, Asset.ip, Asset.preserved_ips))).all()
    if not assets:
        return {}
    rows = db.scalars(select(o).where(o.asset_id.in_([a.id for a in assets]), o.gone_at.is_(None))
                      .options(load_only(o.asset_id, o.source, o.source_key, o.ip, o.ips, o.gone_at))).all()
    by_asset: dict[int, list[AssetObservation]] = defaultdict(list)
    for row in rows:
        by_asset[row.asset_id].append(row)
    candidates = {}
    for a in assets:
        groups = candidate_networks(a, by_asset[a.id])
        if cidrs is not None:
            addresses = {ip for ips in groups.values() for ip in ips}
            groups = {c: {ip for ip in addresses if ipaddress.ip_address(ip) in net} for c, net in nets.items()}
            groups = {c: ips for c, ips in groups.items() if ips}
        if groups:
            candidates[a.id] = groups
    evidence = docker_evidence(db, [row for row in rows if row.asset_id in candidates])
    result: dict[str, list[dict]] = defaultdict(list)
    for a in sorted(assets, key=lambda a: ((a.fqdn or a.name).casefold(), a.id)):
        if a.id not in evidence:
            continue
        for cidr, ips in candidates[a.id].items():
            result[cidr].append({'id': a.id, 'name': a.name, 'fqdn': a.fqdn, 'ip': a.ip,
                                'ips': sorted(ips, key=ipaddress.ip_address), 'source': evidence[a.id]})
    return dict(sorted(result.items(), key=lambda pair: ipaddress.ip_network(pair[0])))


def docker_registry(db: Session) -> dict:
    return {'items': [{'cidr': cidr, 'host_count': len(hosts)} for cidr, hosts in registry_hosts(db).items()]}


def docker_hosts(db: Session, cidr: str, limit: int, offset: int) -> dict:
    hosts = registry_hosts(db, [cidr]).get(cidr, [])
    return {'total': len(hosts), 'items': hosts[offset:offset + limit]}
