"""Snapshot-scoped firewall catalogue and evidence for the Radar overview."""
from sqlalchemy import Text, cast, delete, func, insert, select
from sqlalchemy.orm import Session

from api.modules.radar.firewall_access import FirewallPolicy
from api.modules.radar.models import FirewallEntry, NettraceDevice, PublicationAccess

LEGACY_ACCESS = {'status': 'unknown', 'reason': 'Снимок сохранён без оценки firewall. Запустите синхронизацию NetTrace.',
                 'segments': [], 'interfaces': []}


def save_firewall(db: Session, device_row: NettraceDevice, firewall: dict, assessments: list[dict]) -> None:
    save_assessments(db, device_row, firewall, assessments)
    device = device_row.id
    db.execute(delete(FirewallEntry).where(FirewallEntry.device_row_id == device))
    for kind, section, key in [('policy', 'policies', 'id'), ('object', 'objects', 'id'), ('rule', 'rules', 'rule_id')]:
        items = firewall.get(section, [])
        for start in range(0, len(items), 500):
            db.execute(insert(FirewallEntry), [
                {'device_row_id': device, 'kind': kind, 'ordinal': i, 'ref': item[key], 'data': item}
                for i, item in enumerate(items[start:start + 500], start)])


def save_assessments(db: Session, device_row: NettraceDevice, firewall: dict, assessments: list[dict]) -> None:
    if len(assessments) != len(device_row.document.get('publications', [])):
        raise ValueError('Число результатов firewall не совпало с числом публикаций')
    device = device_row.id
    db.execute(delete(PublicationAccess).where(PublicationAccess.device_row_id == device))
    meta = firewall.get('rules_meta') or {}
    for start in range(0, len(assessments), 500):
        db.execute(insert(PublicationAccess), [
            {'device_row_id': device, 'publication_index': i, 'status': row['status'],
             'data': {**row, 'snapshot': meta.get('snapshot'), 'policy_source': meta.get('policy_source')}}
            for i, row in enumerate(assessments[start:start + 500], start)])


def legacy_access(access: dict | None, pub: dict, topology: FirewallPolicy) -> dict:
    result = {**(access or LEGACY_ACCESS), **topology.ingress(pub)}
    if (result.get('reason') or '').startswith(('Внешний вход публикации не установлен.', 'В NAT не указан вход')):
        result['reason'] = 'Оценка сохранена до разделения политики и пути. Запустите синхронизацию NetTrace для пересчёта.'
    return result


def fill_legacy_ingress(db: Session, page: list[dict]) -> None:
    """Old and NAT-only snapshots can still describe ingress without a firewall catalogue."""
    missing = {row['device_row_id'] for row in page if not (row['firewall_access'] or {}).get('ingress_status')}
    if not missing:
        return
    devices = db.execute(select(NettraceDevice.id, NettraceDevice.document['interfaces'])
                         .where(NettraceDevice.id.in_(missing)).limit(len(missing)))
    topology = {key: FirewallPolicy({}, interfaces or []) for key, interfaces in devices}
    for row in page:
        access = row['firewall_access'] or {}
        if not access.get('ingress_status'):
            row['firewall_access'] = legacy_access(access, row['publication'], topology[row['device_row_id']])


def _references(items):
    return {item['id'] for item in items if item.get('kind') == 'ref' and item.get('id')}


def rule_page(db, device, q, offset, limit, rule_id):
    entry = FirewallEntry
    scope = entry.device_row_id == device
    filters = [scope, entry.kind == 'rule']
    if rule_id:
        filters.append(entry.ref == rule_id)
    if q.strip():
        escaped = q.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
        filters.append(cast(entry.data, Text).ilike(f'%{escaped}%', escape='\\'))
    total = db.scalar(select(func.count()).select_from(entry).where(*filters))
    rules = list(db.scalars(select(entry.data).where(*filters).order_by(entry.ordinal).offset(offset).limit(limit)))
    policies = list(db.scalars(select(entry.data).where(scope, entry.kind == 'policy').order_by(entry.ordinal)))
    want = set()
    for rule in rules:
        for cell in ('source', 'destination', 'service'):
            want.update(_references((rule.get(cell) or {}).get('items') or []))
    objects = []
    seen = set()
    while want:
        seen.update(want)
        rows = db.scalars(select(entry.data).where(scope, entry.kind == 'object', entry.ref.in_(want)).order_by(entry.ordinal))
        want = set()
        for obj in rows:
            objects.append(obj)
            want.update(_references(obj.get('members') or []))
        want.difference_update(seen)
    return {'items': rules, 'total': total, 'policies': policies, 'objects': objects}
