"""nginx listeners and exact asset bindings from the current Radar snapshots."""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, defer

from api.modules.assets.models import Asset, AssetObservation
from api.modules.radar.models import RadarAddressBinding, RadarServer, RadarSnapshot
from api.modules.radar.parser import PARSER_VERSION
from api.modules.radar.paths import interface_ipv4, ipv4, listen_address
from api.modules.radar.snapshot_document import snapshot_document
from api.platform.services.access import Access, allows


def catalog_asset(assets: list[Asset], host: str) -> tuple[dict[str, Any] | None, bool]:
    name = host.lower().rstrip('.')
    matches = [a for a in assets if (a.ip == host if ipv4(host) else name in (a.name.lower().rstrip('.'), a.fqdn.lower().rstrip('.')))]
    if len(matches) != 1:
        return None, len(matches) > 1
    a = matches[0]
    return {'id': a.id, 'name': a.name, 'ip': a.ip, 'updated_at': a.updated_at}, False


def nginx_catalog(db: Session, access: Access, extra_hosts: list[str] | None = None, *,
                  stored_only: bool = False) -> tuple[list[dict[str, Any]], list[Asset], list[str]]:
    stored_only = stored_only or bool(db.info.get('radar_package'))
    stmt = (select(RadarSnapshot, RadarAddressBinding).join(RadarServer, RadarServer.latest_snapshot_id == RadarSnapshot.id)
            .outerjoin(RadarAddressBinding, RadarAddressBinding.server_id == RadarServer.id)
            .order_by(RadarServer.id).limit(1001).execution_options(yield_per=1))
    if stored_only:
        stmt = stmt.options(defer(RadarSnapshot.original_encrypted))
    result = db.execute(stmt)
    rows: list[Any] = []
    size = 0
    try:
        for row in result:
            size += len(json.dumps(row[0].document).encode())
            if len(rows) >= 1000 or size > 32 * 1024 * 1024:
                raise HTTPException(413, 'Каталог корреляции превышает 1000 серверов или 32 МиБ. Уменьшите объём импортированных конфигураций.')
            rows.append(row)
    finally:
        result.close()
    warnings = []
    if stored_only and any(s.document.get('parser_version', 0) < PARSER_VERSION for s, _ in rows):
        warnings.append('Есть конфигурации, сохранённые старой версией парсера. Для них часть связей может отсутствовать.')
    assets: list[Asset] = []
    if allows(access, 'assets', 'read'):
        names = {s.document['hostname'].lower().rstrip('.') for s, _ in rows} | {h.lower().rstrip('.') for h in extra_hosts or []}
        assets = list(db.scalars(select(Asset).where(Asset.merged_into.is_(None), or_(func.lower(Asset.fqdn).in_(names), func.lower(Asset.name).in_(names), Asset.ip.in_(names))).limit(2001))) if names else []
        if len(assets) > 2000:
            assets = []
            warnings.append('Слишком много совпадений в Assets; автоматические привязки Assets не используются.')
    else:
        warnings.append('Нет прав чтения Assets. Для автоматического сопоставления используются данные конфигураций nginx.')
    asset_ips: dict[int, set[str]] = defaultdict(set)
    if assets:
        for a in assets:
            asset_ips[a.id].update([a.ip, *(a.preserved_ips or [])])
        observations = select(AssetObservation.asset_id, AssetObservation.ip, AssetObservation.ips).where(
            AssetObservation.asset_id.in_(list(asset_ips)), AssetObservation.gone_at.is_(None))
        for asset_id, primary, ips in db.execute(observations):
            asset_ips[asset_id].update([primary, *(ips or [])])
    catalog = []
    for snapshot, binding in rows:
        doc = snapshot.document if stored_only else snapshot_document(snapshot)
        asset, ambiguous = catalog_asset(assets, doc['hostname'])
        # Most reliable source wins per IP. A map key alone is only a possible match.
        sources = {h['ip']: 'server_addr_map' for h in doc.get('server_addr_hints', [])}
        if binding:
            sources.update({ip: 'manual' for ip in binding.addresses})
        if asset:
            sources.update({ip: 'assets' for value in asset_ips[asset['id']] if (ip := interface_ipv4(value))})
        for site in [*doc['servers'], *doc.get('streams', [])]:
            for listener in site.get('listen', []):
                if ip := listen_address(listener):
                    sources[ip] = 'config_listen'
        addresses = [{'ip': ip, 'source': source} for ip, source in sources.items()]
        catalog.append({'snapshot_id': snapshot.id, 'server_id': snapshot.server_id, 'hostname': doc['hostname'],
                        'imported_at': snapshot.imported_at, 'addresses': addresses, 'asset': asset,
                        'asset_ambiguous': ambiguous, 'sites': doc['servers'], 'streams': doc.get('streams', [])})
    return catalog, assets, warnings
