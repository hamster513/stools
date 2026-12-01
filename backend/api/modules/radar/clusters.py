"""Local presentation groups; evidence and NetTrace device identifiers stay in the snapshot."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from uuid import UUID

from fastapi import HTTPException
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.db.models import AppSetting
from api.modules.radar.models import NettraceConfig, NettraceDevice, NettraceSnapshot
from api.modules.radar.nettrace_client import StrictModel


class ClusterIn(StrictModel):
    name: str = Field(min_length=1, max_length=255)
    members: list[UUID] = Field(min_length=2, max_length=1000)


class ClusterUpdate(StrictModel):
    snapshot_id: int
    revision: int = Field(ge=0)
    groups: list[ClusterIn] = Field(max_length=500)


def setting_key(cfg: NettraceConfig) -> str:
    return 'nettrace.groups.' + hashlib.sha256(cfg.url.encode()).hexdigest()[:48]


def directory(db: Session, cfg: NettraceConfig | None) -> dict:
    row = db.get(AppSetting, setting_key(cfg)) if cfg else None
    return json.loads(row.value_json) if row else {'revision': 0, 'groups': []}


def save(db: Session, cfg: NettraceConfig, payload: ClusterUpdate, user: str) -> None:
    current = directory(db, cfg)
    if current['revision'] != payload.revision or cfg.latest_snapshot_id != payload.snapshot_id:
        raise HTTPException(409, 'Снимок или состав кластеров изменился. Откройте редактор заново.')
    visible = set(db.scalars(select(NettraceDevice.device_id).where(NettraceDevice.snapshot_id == payload.snapshot_id)))
    existing = {m for g in current['groups'] for m in g['members']}
    names: set[str] = set()
    used: set[str] = set()
    groups = []
    for group in payload.groups:
        name = group.name.strip()
        members = [str(m) for m in group.members]
        if not name or name.casefold() in names:
            raise HTTPException(422, 'Каждому кластеру нужно уникальное название.')
        if len(set(members)) != len(members) or used.intersection(members):
            raise HTTPException(422, 'Устройство может входить только в один кластер.')
        if not set(members) <= visible | existing:
            raise HTTPException(422, 'Устройство отсутствует в текущем снимке.')
        groups.append({'name': name, 'members': sorted(members)})
        names.add(name.casefold())
        used.update(members)
    key = setting_key(cfg)
    row = db.get(AppSetting, key) or AppSetting(key=key)
    row.value_json = json.dumps({'revision': current['revision'] + 1, 'groups': groups}, ensure_ascii=False)
    row.updated_at, row.updated_by = dt.datetime.now(dt.UTC), user
    db.add(row)
    db.commit()


def membership(groups: list[dict]) -> dict[str, str]:
    return {member: group['name'] for group in groups for member in group['members']}


def fingerprint(item: dict, kind: str) -> str:
    if kind == 'rules':
        value = {k: v for k, v in item.items() if k not in ('id', 'order')}
        for side in ('source', 'destination'):
            if isinstance(value.get(side), dict):
                value[side] = {key: ({**obj, 'addresses': sorted(obj['addresses'], key=str)}
                                     if isinstance(obj, dict) and isinstance(obj.get('addresses'), list) else obj)
                               for key, obj in value[side].items()}
    else:
        value = {k: v for k, v in item.items() if k != 'nat_rule_id'}
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def summary(device: NettraceDevice) -> dict:
    doc = device.document
    return {'id': device.id, 'device_id': device.device_id, 'name': device.name,
            'device': doc.get('device', {}), 'interfaces_count': len(doc.get('interfaces', [])),
            'rules_count': len(doc.get('rules', [])), 'publications_count': len(doc.get('publications', [])),
            'publications_status': doc.get('publications_meta', {}).get('status')}


def merged(devices: list[NettraceDevice], name: str, *, detail: bool = False) -> tuple[dict, dict]:
    # Per-rule provenance stays addressable even when source IDs or rule numbers differ across nodes.
    entries: dict[str, dict[str, dict]] = {'rules': {}, 'publications': {}}
    interfaces = []
    members = []
    for device in devices:
        member = summary(device)
        members.append(member)
        if detail:
            interfaces.extend({**i, 'node': device.name} for i in device.document.get('interfaces', []))
        for kind, items in entries.items():
            for row in device.document.get(kind, []):
                key = fingerprint(row, kind)
                if not detail:
                    items[key] = {}
                    continue
                if key not in items:
                    items[key] = {**row, 'nodes': []}
                origin = {'name': device.name, 'device_row_id': device.id}
                if kind == 'rules':
                    origin.update(id=row.get('id'), order=row.get('order'))
                else:
                    origin['id'] = row.get('nat_rule_id')
                items[key]['nodes'].append(origin)
    info = {**members[0], 'name': name, 'members': members, 'interfaces_count': sum(m['interfaces_count'] for m in members),
            'rules_count': len(entries['rules']), 'publications_count': len(entries['publications'])}
    statuses = {m['publications_status'] for m in members}
    info['publications_status'] = next(iter(statuses)) if len(statuses) == 1 else 'partial'
    if not detail:
        return info, {}
    sources = [{'name': d.name, **{k: d.document.get(k) for k in ('interfaces_meta', 'rules_meta', 'publications_meta')}} for d in devices]
    doc = {'sources': sources, 'device': {'name': name}, 'interfaces': interfaces, **{k: list(v.values()) for k, v in entries.items()}}
    return info, doc


def inventory_page(db: Session, snap: NettraceSnapshot, groups: list[dict], q: str, offset: int, limit: int):
    names = membership(groups)
    devices = db.execute(select(NettraceDevice.id, NettraceDevice.device_id, NettraceDevice.name)
                         .where(NettraceDevice.snapshot_id == snap.id).order_by(NettraceDevice.id)).all()
    logical: dict[tuple[bool, str], list] = {}
    for device in devices:
        group = names.get(device.device_id)
        key = (True, group) if group else (False, str(device.id))
        logical.setdefault(key, []).append(device)
    matches = [(key if is_group else '', nodes) for (is_group, key), nodes in logical.items()]
    needle = q.casefold()
    matches = [(group, nodes) for group, nodes in matches if needle in group.casefold()
               or any(needle in n.name.casefold() for n in nodes)]
    matches.sort(key=lambda pair: ((pair[0] or pair[1][0].name).casefold(), pair[1][0].id))
    page = matches[offset:offset + limit]
    ids = [n.id for _, nodes in page for n in nodes]
    docs = {d.id: d for d in db.scalars(select(NettraceDevice).where(NettraceDevice.id.in_(ids)))} if ids else {}
    return len(matches), [merged([docs[n.id] for n in nodes], group)[0] if group else summary(docs[nodes[0].id])
                          for group, nodes in page]


def display_name(db: Session, cfg: NettraceConfig, device: NettraceDevice) -> str:
    return membership(directory(db, cfg)['groups']).get(device.device_id, device.name)
