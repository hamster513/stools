"""Manual topology and source-backed network/owner views. Never modifies observations."""
import datetime as dt
import ipaddress
from collections import defaultdict

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, defer

from api.db.models import _utcnow
from api.modules.assets.core.matching import normalize_ip
from api.modules.assets.models import Asset, AssetObservation, Network
from api.modules.assets.topology_models import HostEndpoint, HostLinkGroup, HostLinkMember


def ip(value: str) -> str:
    normalized = normalize_ip(value)
    if not normalized:
        raise ValueError(f"Некорректный IP: {value}")
    address = ipaddress.ip_address(normalized)
    if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
        raise ValueError("Нужен адрес хоста, VIP или NAT")
    return normalized


def identity_exclusions(db: Session) -> tuple[set[str], set[int]]:
    rows = db.execute(select(HostEndpoint.address, HostEndpoint.record_asset_id)).all()
    return {r.address for r in rows}, {r.record_asset_id for r in rows if r.record_asset_id is not None}


def guard_unlink(db: Session, ids: list[int]) -> None:
    linked = db.scalar(select(HostLinkMember.asset_id).where(HostLinkMember.asset_id.in_(ids)).limit(1))
    bound = db.scalar(select(HostEndpoint.id).where(HostEndpoint.record_asset_id.in_(ids)).limit(1))
    if linked is not None or bound is not None:
        raise ValueError("Сначала измените связи хостов, VIP и NAT: удаление или отвязка потеряет их назначение")


def move_member(db: Session, old_id: int, new_id: int) -> None:
    if db.scalar(select(HostEndpoint.id).where(HostEndpoint.record_asset_id.in_([old_id, new_id])).limit(1)):
        raise ValueError("VIP и NAT связаны с хостами; для объединения сначала удалите назначение адреса")
    old = list(db.scalars(select(HostLinkMember).where(HostLinkMember.asset_id == old_id)))
    target = set(db.scalars(select(HostLinkMember.group_id).where(HostLinkMember.asset_id == new_id)))
    if any(row.group_id in target for row in old):
        raise ValueError("Это участники одной связки. Сначала исправьте состав связки")
    for row in old:
        row.asset_id = new_id
    for endpoint in db.scalars(select(HostEndpoint).where(HostEndpoint.target_host_id == old_id)):
        endpoint.target_host_id = new_id
    for group in db.scalars(select(HostLinkGroup).where(HostLinkGroup.id.in_([row.group_id for row in old]))):
        group.revision += 1


def host_view(a: Asset) -> dict:
    return {"id": a.id, "name": a.name, "fqdn": a.fqdn, "ip": a.ip}


def save_group(db: Session, payload: dict, actor: str, group_id: int | None = None) -> dict:
    name = payload['name'].strip()
    if not name:
        raise ValueError("Укажите название связки")
    ids = list(dict.fromkeys(payload['member_ids']))
    if not 2 <= len(ids) <= 50:
        raise ValueError("В связке должно быть от 2 до 50 разных хостов")
    assets = list(db.scalars(select(Asset).where(Asset.id.in_(ids), Asset.merged_into.is_(None))))
    if len(assets) != len(ids):
        raise ValueError("Участник не найден или уже объединён")
    if db.scalar(select(HostEndpoint.id).where(HostEndpoint.record_asset_id.in_(ids)).limit(1)):
        raise ValueError("Запись VIP/NAT нельзя назначить хостом")
    endpoints = []
    for entry in payload['endpoints']:
        kind = entry['kind']
        if kind not in ('vip', 'nat'):
            raise ValueError("Неизвестный вид адреса")
        endpoints.append({"kind": kind, "address": ip(entry['address']),
                          "target_ip": ip(entry['target_ip']) if kind == 'nat' else '',
                          "target_host_id": entry.get('target_host_id') if kind == 'nat' else None})
    addresses = [entry['address'] for entry in endpoints]
    if len(set(addresses)) != len(addresses):
        raise ValueError("Адрес в связке повторяется")
    vip = {e['address'] for e in endpoints if e['kind'] == 'vip'}
    if any(normalize_ip(a.ip) in vip for a in assets):
        raise ValueError("VIP совпадает с основным адресом участника; сначала уточните основной IP хоста")
    for entry in endpoints:
        if entry['kind'] == 'nat':
            if entry['address'] == entry['target_ip']:
                raise ValueError("Внешний и внутренний адрес NAT должны отличаться")
            target = entry['target_host_id']
            if (target is None and entry['target_ip'] not in vip) or (target is not None and target not in ids):
                raise ValueError("NAT должен указывать на VIP этой связки или её участника")
            if target is not None and entry['target_ip'] in vip:
                raise ValueError("Для общего VIP выберите цель «VIP», а не отдельный хост")
    group = db.scalar(select(HostLinkGroup).where(HostLinkGroup.id == group_id).with_for_update()) if group_id else None
    if group_id and group is None:
        raise ValueError("Связка не найдена")
    if group and payload.get('revision') != group.revision:
        raise ValueError("Связка уже изменена. Закройте окно и откройте свежую карточку")
    # Same address in separate groups would make matching/ownership ambiguous.
    conflict = db.scalar(select(HostEndpoint.id).where(HostEndpoint.address.in_(addresses),
                         HostEndpoint.group_id != group_id if group_id else True).limit(1))
    if conflict:
        raise ValueError("Этот VIP/NAT уже назначен другой связке")
    existing = list(db.scalars(select(Asset).where(Asset.ip.in_(addresses), Asset.merged_into.is_(None)))) if addresses else []
    by_ip = defaultdict(list)
    for a in existing:
        by_ip[normalize_ip(a.ip)].append(a)
    for entry in endpoints:
        records = by_ip[entry['address']]
        if len(records) > 1:
            raise ValueError(f"Адрес {entry['address']} принадлежит нескольким записям; сначала уточните активы")
        if records:
            record = records[0]
            sources = set(db.scalars(select(AssetObservation.source).where(AssetObservation.asset_id == record.id)))
            member = db.scalar(select(HostLinkMember.asset_id).where(HostLinkMember.asset_id == record.id).limit(1))
            if record.id in ids or member is not None or sources - {'rt'}:
                raise ValueError(f"Адрес {entry['address']} — основной IP хоста; нельзя назначить его записью VIP/NAT")
            entry['record_asset_id'] = record.id
    if group is None:
        group = HostLinkGroup(name=name, actor=actor)
        db.add(group); db.flush()
    else:
        group.revision += 1
        db.execute(delete(HostEndpoint).where(HostEndpoint.group_id == group.id))
        db.execute(delete(HostLinkMember).where(HostLinkMember.group_id == group.id))
    group.name, group.note, group.actor = name, payload.get('note', '').strip(), actor
    group.updated_at = _utcnow()
    db.add_all(HostLinkMember(group_id=group.id, asset_id=asset_id) for asset_id in ids)
    db.add_all(HostEndpoint(group_id=group.id, **entry) for entry in endpoints)
    db.flush()
    return group_view(db, group)


def group_view(db: Session, group: HostLinkGroup, now: dt.datetime | None = None) -> dict:
    from api.modules.assets.services.assets import load_settings
    now = now or _utcnow()
    members = list(db.scalars(select(Asset).join(HostLinkMember, HostLinkMember.asset_id == Asset.id)
                             .where(HostLinkMember.group_id == group.id).order_by(Asset.name, Asset.id)))
    rows = list(db.scalars(select(AssetObservation).where(AssetObservation.asset_id.in_([a.id for a in members]),
                              AssetObservation.source == 'vm', AssetObservation.gone_at.is_(None))))
    by_host = defaultdict(list)
    for row in rows:
        by_host[row.asset_id].append(row)
    threshold = now - dt.timedelta(days=int(load_settings(db)['stale_days']))
    endpoints = []
    for endpoint in db.scalars(select(HostEndpoint).where(HostEndpoint.group_id == group.id).order_by(HostEndpoint.kind.desc(), HostEndpoint.id)):
        view = {k: getattr(endpoint, k) for k in ('kind', 'address', 'record_asset_id', 'target_ip', 'target_host_id')}
        if endpoint.kind == 'vip':
            evidence = []
            for member in members:
                observations = by_host[member.id]
                newest = max((r.seen_at for r in observations if r.seen_at), default=None)
                current = [r for r in observations if r.seen_at == newest] if newest else []
                present = any(endpoint.address in {normalize_ip(x) for x in [r.ip, *(r.ips or [])]} for r in current)
                evidence.append({"host": host_view(member), "present": present, "seen_at": newest.isoformat() if newest else None,
                                 "fresh": bool(newest and newest >= threshold)})
            seen = [e for e in evidence if e['present']]
            complete = all(e['fresh'] for e in evidence)
            status = 'ambiguous' if len(seen) > 1 else 'incomplete' if not complete else 'single' if seen else 'not_seen'
            view['ownership'] = {"status": status, "presumed_owner_id": seen[0]['host']['id'] if status == 'single' else None,
                                 "evidence": evidence}
        endpoints.append(view)
    return {"id": group.id, "name": group.name, "note": group.note, "revision": group.revision,
            "actor": group.actor, "updated_at": group.updated_at.isoformat(), "members": [host_view(a) for a in members],
            "endpoints": endpoints}


def groups_for_asset(db: Session, asset_id: int) -> list[dict]:
    ids = set(db.scalars(select(HostLinkMember.group_id).where(HostLinkMember.asset_id == asset_id)))
    ids.update(db.scalars(select(HostEndpoint.group_id).where(HostEndpoint.record_asset_id == asset_id)))
    return [group_view(db, g) for g in db.scalars(select(HostLinkGroup).where(HostLinkGroup.id.in_(ids)).order_by(HostLinkGroup.id))]


def address_networks(db: Session, asset: Asset, rows: list[AssetObservation], docker: list[dict], groups: list[dict], networks: list | None = None) -> list[dict]:
    excluded = {ip for n in docker for ip in n['ips']}
    roles = {e['address']: e['kind'] for g in groups for e in g['endpoints']}
    addresses = [asset.ip, *(asset.preserved_ips or [])]
    addresses += [v for r in rows if r.gone_at is None for v in [r.ip, *(r.ips or [])]]
    if networks is None:
        networks = network_index(db)
    result = []
    for value in dict.fromkeys(addresses):
        try:
            normalized = ip(value)
        except ValueError:
            continue
        if normalized in excluded or any(r['ip'] == normalized for r in result):
            continue
        addr = ipaddress.ip_address(normalized)
        n = next((n for net, n in networks if net.version == addr.version and addr in net), None)
        if normalized == normalize_ip(asset.ip) and asset.network_manual:
            n = db.get(Network, asset.network_id) if asset.network_id else None
        result.append({"ip": normalized, "role": roles.get(normalized, 'host'),
                       "network": {"id": n.id, "cidr": n.cidr, "title": n.title, "zone": n.zone} if n else None})
    return result


def network_index(db: Session) -> list:
    networks = []
    for n in db.scalars(select(Network)):
        try:
            networks.append((ipaddress.ip_network(n.cidr, strict=False), n))
        except ValueError:
            continue
    return sorted(networks, key=lambda pair: pair[0].prefixlen, reverse=True)


def enrich_list(db: Session, items: list[dict]) -> None:
    from api.modules.assets.services.docker_networks import candidate_networks, docker_evidence
    ids = [a['id'] for a in items]
    if not ids:
        return
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_(ids)))}
    rows = list(db.scalars(select(AssetObservation).options(defer(AssetObservation.extra)).where(AssetObservation.asset_id.in_(ids))))
    by_host = defaultdict(list)
    for row in rows:
        by_host[row.asset_id].append(row)
    candidates = {i: candidate_networks(a, by_host[i]) for i, a in assets.items()}
    evidence = docker_evidence(db, [r for r in rows if candidates[r.asset_id]])
    endpoints = list(db.scalars(select(HostEndpoint)))
    roles = [{'endpoints': [{'address': e.address, 'kind': e.kind} for e in endpoints]}]
    by_record = {e.record_asset_id: e for e in endpoints if e.record_asset_id in assets}
    groups = defaultdict(list)
    for aid, name in db.execute(select(HostLinkMember.asset_id, HostLinkGroup.name).join(HostLinkGroup).where(HostLinkMember.asset_id.in_(ids))):
        groups[aid].append(name)
    networks = network_index(db)
    for item in items:
        aid = item['id']
        docker = [{'ips': list(ips)} for ips in candidates[aid].values()] if aid in evidence else []
        item['address_networks'] = address_networks(db, assets[aid], by_host[aid], docker, roles, networks)
        item['linked_groups'] = groups[aid]
        item['endpoint_kind'] = by_record[aid].kind if aid in by_record else None
