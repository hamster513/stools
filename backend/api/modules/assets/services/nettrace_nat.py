"""Read-only NAT evidence from the current NetTrace connection's saved snapshot."""
import ipaddress
import json

from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services.topology import ip
from api.modules.assets.topology_models import HostEndpoint, HostLinkMember
from api.modules.radar import clusters
from api.modules.radar.models import NettraceConfig, NettraceDevice, NettraceSnapshot


def addresses(values):
    result = set()
    for value in values:
        try:
            result.add(ip(value))
        except (ValueError, TypeError):
            pass
    return result


def contains(value, address):
    try:
        if '-' in value:
            first, last = (ipaddress.ip_address(s.strip()) for s in value.split('-', 1))
            return first.version == address.version == last.version and int(first) <= int(address) <= int(last)
        network = ipaddress.ip_network(value, strict=False)
        return network.prefixlen > 0 and address in network
    except (ValueError, TypeError):
        return False


def object_view(obj):
    return {"value": str(obj.get('value', '')), "addresses": obj.get('addresses', [])[:100],
            "resolved": obj.get('resolved') is True,
            "truncated": bool(obj.get('truncated') or len(obj.get('addresses', [])) > 100)}


def change(side):
    before, after = side.get('original', {}), side.get('translated', {})
    if str(after.get('value', '')).lower() == 'original':
        return False
    if not all(o.get('resolved') and not o.get('truncated') for o in (before, after)):
        return None
    left, right = set(before.get('addresses', [])), set(after.get('addresses', []))
    if left and right:
        return left != right
    if not left and not right and str(before.get('value', '')).lower() == str(after.get('value', '')).lower() == 'any':
        return False
    return None


def rule_view(rule, targets):
    matches = []
    sides = {}
    changes = []
    for direction in ('source', 'destination'):
        side = rule.get(direction) or {}
        changes.append(change(side))
        sides[direction] = {}
        for phase in ('original', 'translated'):
            obj = side.get(phase) or {}
            sides[direction][phase] = object_view(obj)
            if obj.get('resolved') is True:
                for address in targets:
                    if any(contains(v, ipaddress.ip_address(address)) for v in obj.get('addresses', [])):
                        matches.append({'address': address, 'side': direction, 'phase': phase})
    if not matches:
        return None
    kind = 'unknown' if None in changes else ('twice' if all(changes) else 'snat' if changes[0] else 'dnat' if changes[1] else 'identity')
    return {"id": str(rule.get('id', '')), "order": rule.get('order'), "type": rule.get('type'),
            "service": str(rule.get('service', '')), "interface": rule.get('interface'),
            "kind": kind, "matches": matches, **sides}


def related_assets(db, values):
    """Exact addresses only: never turn pools/subnets into invented host mappings."""
    if not values:
        return [], False
    rows = db.execute(text("""
        SELECT DISTINCT a.id, a.name, a.fqdn, a.ip FROM asset a
        WHERE a.merged_into IS NULL AND (a.ip = ANY(:ips)
          OR a.preserved_ips ?| :ips
          OR EXISTS (SELECT 1 FROM asset_host_link_member m JOIN asset_host_endpoint e ON e.group_id = m.group_id
            WHERE m.asset_id = a.id AND e.kind = 'vip' AND e.address = ANY(:ips))
          OR EXISTS (SELECT 1 FROM asset_observation o WHERE o.asset_id = a.id
            AND o.gone_at IS NULL AND (o.ip = ANY(:ips) OR o.ips ?| :ips)))
        ORDER BY a.id LIMIT 101
    """), {"ips": sorted(values)}).mappings().all()
    return [dict(r) for r in rows[:100]], len(rows) > 100


def asset_nat(db: Session, asset_id: int, offset: int = 0, limit: int = 25):
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(404, 'Актив не найден')
    if asset.merged_into:
        raise HTTPException(409, 'Актив объединён; откройте основную запись')
    obs = db.scalars(select(AssetObservation).where(AssetObservation.asset_id == asset.id, AssetObservation.gone_at.is_(None)))
    values = [asset.ip, *(asset.preserved_ips or [])]
    values += [v for row in obs for v in [row.ip, *(row.ips or [])]]
    group_ids = select(HostLinkMember.group_id).where(HostLinkMember.asset_id == asset.id)
    values += list(db.scalars(select(HostEndpoint.address).where(HostEndpoint.group_id.in_(group_ids), HostEndpoint.kind == 'vip')))
    targets = sorted(addresses(values))
    cfg = db.get(NettraceConfig, 1)
    result = {"state": 'no_snapshot', "sync_enabled": bool(cfg and cfg.enabled), "snapshot": None,
              "addresses": targets, "items": [], "total": 0, "offset": offset, "limit": limit, "warnings": []}
    snap = db.get(NettraceSnapshot, cfg.latest_snapshot_id) if cfg and cfg.latest_snapshot_id else None
    if snap is None:
        return result
    if snap.generation != cfg.generation:
        result['state'] = 'connection_changed'
        return result
    result.update(state='ready', snapshot={"id": snap.id, "collected_at": snap.collected_at,
                  "checked_at": cfg.synced_at, "snapshot_set_id": snap.snapshot_set_id}, warnings=list(snap.warnings or []))
    items, size = [], 0
    membership = clusters.membership(clusters.directory(db, cfg)['groups'])
    seen = {}

    devices = db.scalars(select(NettraceDevice).where(NettraceDevice.snapshot_id == snap.id)
                         .order_by(NettraceDevice.id).limit(1001).execution_options(yield_per=1))
    try:
        for count, device in enumerate(devices):
            doc = device.document
            size += len(json.dumps(doc).encode())
            if count >= 1000 or size > 64 * 1024 * 1024:
                raise HTTPException(413, 'Снимок NetTrace превышает 1000 устройств или 64 МиБ')
            meta = doc.get('rules_meta') or {}
            if meta.get('status') not in (None, 'ok'):
                result['warnings'].append(f"{device.name}: правила NAT недоступны ({meta['status']})")
            for rule in doc.get('rules', []):
                view = rule_view(rule, targets)
                if view is None:
                    continue
                group = membership.get(device.device_id)
                key = (group, clusters.fingerprint(rule, 'rules')) if group else None
                if key is not None and key in seen:
                    entry = seen[key]
                else:
                    result['total'] += 1
                    entry = None
                    if offset < result['total'] <= offset + limit:
                        entry = view
                        entry.update(device={"id": device.id, "name": group or device.name}, policy=meta.get('snapshot'),
                                     publications=[], publications_truncated=False)
                        items.append(entry)
                    if key is not None:
                        seen[key] = entry
                if entry is not None:
                    for pub in doc.get('publications', []):
                        if pub.get('nat_rule_id') != view['id']:
                            continue
                        publication = {k: pub.get(k) for k in ('external', 'internal', 'protocol', 'ports', 'kind')}
                        if group and publication in entry['publications']:
                            continue
                        if len(entry['publications']) == 20:
                            entry['publications_truncated'] = True
                            break
                        entry['publications'].append(publication)
    finally:
        devices.close()
    for view in items:
        concrete = addresses(v for side in ('source', 'destination') for obj in view[side].values()
                             if obj['resolved'] and not obj['truncated'] for v in obj['addresses'])
        view['assets'], view['assets_truncated'] = related_assets(db, concrete)
    result['items'] = items
    return result
