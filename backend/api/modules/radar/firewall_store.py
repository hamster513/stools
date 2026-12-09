"""Snapshot-scoped firewall catalogue and evidence for the Radar overview."""
from sqlalchemy import Text, cast, delete, func, insert, select
from sqlalchemy.orm import Session

from api.modules.radar.models import FirewallEntry, NettraceDevice, PublicationAccess

LEGACY_ACCESS = {'status': 'unknown', 'reason': 'Снимок сохранён без оценки firewall. Запустите синхронизацию NetTrace.',
                 'segments': [], 'interfaces': []}


def save_firewall(db: Session, device_row: NettraceDevice, firewall: dict, assessments: list[dict]) -> None:
    device = device_row.id
    if len(assessments) != len(device_row.document.get('publications', [])):
        raise ValueError('Число результатов firewall не совпало с числом публикаций')
    db.execute(delete(FirewallEntry).where(FirewallEntry.device_row_id == device))
    db.execute(delete(PublicationAccess).where(PublicationAccess.device_row_id == device))
    for kind, section, key in [('policy', 'policies', 'id'), ('object', 'objects', 'id'), ('rule', 'rules', 'rule_id')]:
        items = firewall.get(section, [])
        for start in range(0, len(items), 500):
            db.execute(insert(FirewallEntry), [
                {'device_row_id': device, 'kind': kind, 'ordinal': i, 'ref': item[key], 'data': item}
                for i, item in enumerate(items[start:start + 500], start)])
    meta = firewall.get('rules_meta') or {}
    for start in range(0, len(assessments), 500):
        db.execute(insert(PublicationAccess), [
            {'device_row_id': device, 'publication_index': i, 'status': row['status'],
             'data': {**row, 'snapshot': meta.get('snapshot'), 'policy_source': meta.get('policy_source')}}
            for i, row in enumerate(assessments[start:start + 500], start)])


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
