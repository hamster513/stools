"""Match source identities to unmerged Assets records only when unambiguous."""

from collections import defaultdict

from fastapi import HTTPException
from sqlalchemy import func, select

from api.modules.assets.models import Asset, AssetObservation
from api.modules.radar.publication_hosts import hosts_by_ip


def asset_matches(db, aliases):
    matches = defaultdict(set)
    if not aliases:
        return {}
    for prefix, source in [("ad-sid:", "ad"), ("ksc-id:", "ksc")]:
        keys = {a[len(prefix) :] for a in aliases if a.startswith(prefix)}
        if keys:
            query = (
                select(AssetObservation.source_key, Asset.id)
                .join(Asset, Asset.id == AssetObservation.asset_id)
                .where(
                    Asset.merged_into.is_(None),
                    AssetObservation.source == source,
                    func.lower(AssetObservation.source_key).in_(keys),
                )
            )
            for key, aid in db.execute(query):
                matches[prefix + key.casefold()].add(aid)
    names = {a[5:] for a in aliases if a.startswith("host:")}
    if names:
        for model in (Asset, AssetObservation):
            norm = func.lower(func.rtrim(model.fqdn, "."))
            stmt = select(norm, Asset.id)
            if model is AssetObservation:
                stmt = stmt.select_from(AssetObservation).join(
                    Asset, Asset.id == AssetObservation.asset_id
                )
            for name, aid in db.execute(stmt.where(norm.in_(names), Asset.merged_into.is_(None))):
                matches["host:" + name].add(aid)
    addresses = {a[3:] for a in aliases if a.startswith("ip:")}
    for ip, servers in hosts_by_ip(db, addresses, True).items():
        matches["ip:" + ip].update(s["id"] for s in servers if s["source"] == "asset")
    return {key: next(iter(ids)) for key, ids in matches.items() if len(ids) == 1}


def for_host(db, host_id, sources):
    asset = db.get(Asset, host_id)
    if asset is None or asset.merged_into is not None:
        raise HTTPException(404, "Хост не найден")
    names = [asset.fqdn]
    ips = [asset.ip, *(asset.preserved_ips or [])]
    aliases = set()
    for obs in db.scalars(select(AssetObservation).where(AssetObservation.asset_id == asset.id)):
        names.append(obs.fqdn)
        ips.extend([obs.ip, *(obs.ips or [])])
        if obs.source == "ad" and "ad" in sources and obs.source_key:
            aliases.add("ad-sid:" + obs.source_key.casefold())
        if obs.source == "ksc" and "ksc" in sources and obs.source_key:
            aliases.add("ksc-id:" + obs.source_key.casefold())
    aliases.update("host:" + n.casefold().rstrip(".") for n in names if n and "." in n.rstrip("."))
    if {"nettrace", "nginx"} & set(sources):
        aliases.update("ip:" + ip for ip in ips if isinstance(ip, str) and ip)
    return {a for a, aid in asset_matches(db, aliases).items() if aid == asset.id}
