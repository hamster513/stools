"""Atomic inventory and explainable, snapshot-checked network calculations."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import time
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from api.crypto import decrypt
from api.jobs import JobCancelled, JobHandle
from api.modules.radar.firewall_access import ANALYSIS_VERSION, FirewallPolicy
from api.modules.radar.firewall_store import save_assessments, save_firewall
from api.modules.radar.models import (
    FirewallEntry,
    NettraceConfig,
    NettraceDevice,
    NettraceEvaluation,
    NettraceSnapshot,
    PublicationAccess,
)
from api.modules.radar.nettrace_client import (
    NettraceClient,
    NettraceError,
    NettraceHttpError,
    PathRequest,
    SnapshotChanged,
    snapshot_set,
)

ALWAYS_LIMITATIONS = ['single_source_address', 'source_port_not_evaluated', 'return_path_not_evaluated',
                      'connection_state_not_modelled', 'unresolved_rules_skipped']


def connection_ready(row: NettraceConfig | None) -> bool:
    return bool(row and row.enabled and row.url and row.token_encrypted)


def saved_snapshot(db: Session, row: NettraceConfig | None) -> NettraceSnapshot | None:
    if row is None or row.latest_snapshot_id is None:
        return None
    snap = db.get(NettraceSnapshot, row.latest_snapshot_id)
    return snap if snap and snap.generation == row.generation else None


def config(db: Session, generation: int | None = None, *, locked: bool = False) -> NettraceConfig:
    row = db.get(NettraceConfig, 1, populate_existing=True, with_for_update=locked)
    if row is None or not connection_ready(row):
        raise NettraceError('Подключение NetTrace не настроено или отключено')
    if generation is not None and row.generation != generation:
        raise NettraceError('Подключение NetTrace изменилось. Запустите задачу заново')
    return row


def request_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _wait(seconds: float, handle: JobHandle | None) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if handle and handle.cancelled():
            raise JobCancelled()
        time.sleep(min(.25, max(0, deadline-time.monotonic())))


def paced(db: Session, generation: int, evaluation: bool, handle: JobHandle | None) -> None:
    if handle and handle.cancelled():
        raise JobCancelled()
    row = config(db, generation, locked=True)
    now = dt.datetime.now(dt.UTC)
    slot = max(now, row.next_request_at or now, (row.next_evaluation_at or now) if evaluation else now)
    row.next_request_at = slot + dt.timedelta(seconds=1)
    if evaluation:
        row.next_evaluation_at = slot + dt.timedelta(seconds=2.1)
    db.commit()
    _wait(max(0, (slot-now).total_seconds()), handle)
    config(db, generation)
    db.commit()


def make_client(db: Session, row: NettraceConfig, handle: JobHandle | None = None) -> NettraceClient:
    generation, url, token, ca = row.generation, row.url, decrypt(row.token_encrypted), row.ca_pem
    return NettraceClient(url, token, ca, wait=lambda seconds: _wait(seconds, handle),
                          before_request=lambda evaluation: paced(db, generation, evaluation, handle))


def _id(value: Any) -> str | None:
    return value.get('id') if isinstance(value, dict) else None


def _set_map(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row['device']['id']: row for row in data['devices']}


def _firewall_catalog(client: NettraceClient, device_id: str, entry: dict, set_id: str) -> dict:
    path = f'/devices/{device_id}'
    try:
        objects, om = client.pages(path+'/firewall-objects', snapshot_set_id=set_id)
        rules, rm = client.pages(path+'/firewall-rules', snapshot_set_id=set_id)
    except NettraceHttpError as exc:
        if exc.status_code not in (403, 404):
            raise
        return {'status': 'no_scope' if exc.status_code == 403 else 'unavailable',
                'rules': [], 'objects': [], 'policies': [], 'rules_meta': {}, 'objects_meta': {}}
    for meta in (om, rm):
        if (meta.get('snapshot_set_id') != set_id or _id(meta.get('device')) != device_id
                or _id(meta.get('snapshot')) != _id(entry['policy_snapshot'])
                or ('policy_source' in entry and _id(entry['policy_source']) != _id(meta.get('policy_source')))):
            raise SnapshotChanged('Каталог firewall относится к другому устройству или снимку')
        if (meta.get('status') not in ('ok', 'no_snapshot', 'unsupported_platform')
                or type(meta.get('complete')) is not bool or not isinstance(meta.get('incomplete_reasons'), list)):
            raise NettraceError('Некорректная полнота или статус каталога firewall NetTrace')
    if om['status'] != rm['status'] or _id(om.get('policy_source')) != _id(rm.get('policy_source')):
        raise SnapshotChanged('Правила и объекты NetTrace относятся к разным политикам')
    policies = rm.pop('policies', [] if rm['status'] != 'ok' else None)
    if not isinstance(policies, list) or any(not isinstance(layer, dict) for layer in policies):
        raise NettraceError('Некорректный список слоёв firewall NetTrace')
    for records, field in ((rules, 'rule_id'), (objects, 'id'), (policies, 'id')):
        ids = [item.get(field) for item in records]
        if any(not isinstance(uid, str) or not uid for uid in ids) or len(set(ids)) != len(ids):
            raise NettraceError('У правил, слоёв или объектов NetTrace отсутствуют или повторяются ID')
    return {'status': rm['status'], 'objects': objects, 'rules': rules, 'policies': policies,
            'rules_meta': rm, 'objects_meta': om}


def _nat_inventory(client: NettraceClient, device: dict, entry: dict, set_id: str) -> dict:
    path = f"/devices/{device['id']}"
    interfaces, tm = client.pages(path+'/interfaces', snapshot_set_id=set_id)
    rules, rm = client.pages(path+'/nat-rules', snapshot_set_id=set_id)
    publications, pm = client.pages(path+'/nat-publications', snapshot_set_id=set_id)
    if (_id(tm.get('snapshot')) != _id(entry['topology_snapshot'])
            or _id(rm.get('snapshot')) != _id(entry['policy_snapshot'])
            or _id(pm.get('snapshot')) != _id(entry['policy_snapshot'])):
        raise SnapshotChanged('Данные устройства относятся к другому снимку')
    if pm.get('status') not in ('ok', 'no_snapshot', 'no_topology', 'unsupported_platform'):
        raise NettraceError('Неизвестный статус NAT-публикаций NetTrace')
    return {'device': device, 'interfaces': interfaces, 'rules': rules, 'publications': publications,
            'interfaces_meta': tm, 'rules_meta': rm, 'publications_meta': pm}


def _assessments(doc: dict, fw: dict) -> list[dict]:
    nat_by_id = {rule['id']: rule for rule in doc['rules'] if rule.get('id')}
    policy = FirewallPolicy(fw, doc.get('interfaces') or [])
    return [policy.publication_access(pub, nat_by_id.get(pub.get('nat_rule_id'))) for pub in doc['publications']]


def _refresh_legacy_access(db: Session, snapshot_id: int) -> bool:
    """Re-evaluate outdated decisions once, from the same immutable catalogue."""
    old = select(PublicationAccess.device_row_id).where(
        PublicationAccess.device_row_id == NettraceDevice.id,
        PublicationAccess.data['ingress_status'].as_string().is_(None)
        | PublicationAccess.data['analysis_version'].as_string().is_distinct_from(str(ANALYSIS_VERSION)))
    devices = db.scalars(select(NettraceDevice).where(
        NettraceDevice.snapshot_id == snapshot_id, old.exists(),
        NettraceDevice.document['firewall']['status'].as_string() == 'ok').execution_options(yield_per=1))
    changed = False
    for device in devices:
        fw = {**device.document['firewall'], 'rules': [], 'policies': [], 'objects': []}
        sections = {'rule': 'rules', 'policy': 'policies', 'object': 'objects'}
        for kind, data in db.execute(select(FirewallEntry.kind, FirewallEntry.data)
                                     .where(FirewallEntry.device_row_id == device.id).order_by(FirewallEntry.ordinal)):
            fw[sections[kind]].append(data)
        save_assessments(db, device, fw, _assessments(device.document, fw))
        changed = True
    return changed


def _synchronize_set(db: Session, client: NettraceClient, generation: int, handle: JobHandle | None) -> dict[str, Any]:
    # Request pacing and progress reporting commit their own session. All inventory
    # writes here are in a separate transaction, invisible until the set is verified.
    before = snapshot_set(client.request('GET', '/snapshot-set'))
    row = config(db, generation)
    previous_id, previous_check = row.latest_snapshot_id, row.synced_at
    previous = saved_snapshot(db, row)
    set_id = before['id']
    expected = _set_map(before)
    if len(expected) > 1000:
        raise NettraceError('В NetTrace больше 1000 устройств: сузьте область доступа ключа')
    same_set = previous is not None and previous.snapshot_set_id == set_id
    if same_set and previous is not None:
        snap = previous
        statuses = dict(db.execute(select(NettraceDevice.device_id, NettraceDevice.document['firewall']['status'].as_string())
                                   .where(NettraceDevice.snapshot_id == snap.id)).all())
        if set(statuses) != set(expected):
            raise NettraceError('Состав сохранённого снимка NetTrace не совпадает с набором')
        devices = [v['device'] for key, v in expected.items() if statuses[key] in (None, 'no_scope', 'unavailable')]
    else:
        devices, _ = client.pages('/devices')
        if len(devices) != len(expected) or {d.get('id') for d in devices} != set(expected):
            raise SnapshotChanged('Изменился состав видимых устройств NetTrace')
        snap = NettraceSnapshot(generation=generation, snapshot_set_id=set_id, snapshot_set=before,
                                device_count=len(devices), warnings=['NAT-публикации могут содержать неполные списки адресов или портов.'])
        db.add(snap)
        db.flush()
    scope_denied = None
    changed = not same_set or _refresh_legacy_access(db, snap.id)
    nat_bytes = 0
    for index, device in enumerate(devices):
        try:
            device_id = str(UUID(device['id']))
        except (ValueError, KeyError, TypeError):
            raise NettraceError('Некорректный идентификатор устройства NetTrace') from None
        if not isinstance(device.get('name'), str) or len(device['name']) > 255:
            raise NettraceError('Некорректное имя устройства NetTrace')
        entry = expected[device_id]
        if same_set:
            target = db.execute(select(NettraceDevice).where(NettraceDevice.snapshot_id == snap.id,
                                NettraceDevice.device_id == device_id)).scalar_one()
        else:
            doc = _nat_inventory(client, device, entry, set_id)
            nat_bytes += len(json.dumps(doc, ensure_ascii=False).encode())
            if nat_bytes > 64 * 1024 * 1024:
                raise NettraceError('Данные NAT NetTrace превышают 64 МиБ: сузьте область ключа')
            target = NettraceDevice(snapshot_id=snap.id, device_id=device_id, name=device['name'], document=doc)
            db.add(target)
            db.flush()
        fw = scope_denied or _firewall_catalog(client, device_id, entry, set_id)
        if fw['status'] == 'no_scope':
            scope_denied = fw
        if not same_set or target.document.get('firewall', {}).get('status') != fw['status']:
            target.document = {**target.document, 'firewall': {key: fw[key] for key in ('status', 'rules_meta', 'objects_meta')}}
            save_firewall(db, target, fw, _assessments(target.document, fw))
            db.flush()
            changed = True
        if handle:
            handle.tick(index+1, message=f'NetTrace: устройств {index+1}/{len(devices)}', total=len(devices))
    if (devices or not same_set) and snapshot_set(client.request('GET', '/snapshot-set')) != before:
        raise SnapshotChanged('Набор снимков изменился во время синхронизации')
    if handle and handle.cancelled():
        raise JobCancelled()
    row = config(db, generation, locked=True)
    if row.latest_snapshot_id != previous_id or row.synced_at != previous_check:
        raise SnapshotChanged('Другая синхронизация обновила снимок NetTrace')
    row.latest_snapshot_id, row.synced_at = snap.id, dt.datetime.now(dt.UTC)
    outcome = {'snapshot_id': snap.id, 'devices': snap.device_count, 'unchanged': not changed}
    db.commit()
    return outcome


def synchronize(db: Session, handle: JobHandle | None = None) -> dict[str, Any]:
    row = config(db)
    generation = row.generation
    with make_client(db, row, handle) as client:
        for attempt in range(2):
            try:
                with Session(bind=db.get_bind()) as inventory:
                    outcome = _synchronize_set(inventory, client, generation, handle)
                db.expire_all()
                return outcome
            except SnapshotChanged:
                if attempt:
                    raise NettraceError('Снимки NetTrace меняются во время сбора. Предыдущие данные сохранены') from None
    raise NettraceError('Синхронизация NetTrace не завершена')


def assess(before: dict[str, Any], after: dict[str, Any], response: dict[str, Any], request: dict[str, Any]) -> tuple[str, bool, list[str]]:
    verdict = response.get('verdict')
    if verdict not in ('allowed', 'blocked', 'conditional', 'unknown') or type(response.get('complete')) is not bool or type(response.get('truncated')) is not bool:
        raise NettraceError('Некорректный формат результата расчёта NetTrace')
    paths = response.get('paths')
    if not isinstance(paths, list) or len(paths) > 256:
        raise NettraceError('Некорректный или слишком большой список путей NetTrace')
    try:
        echo = PathRequest.model_validate(response.get('request')).model_dump(mode='json', exclude_none=True)
    except ValueError:
        raise NettraceError('NetTrace не вернул исходные параметры расчёта') from None
    if echo != request:
        raise NettraceError('Ответ NetTrace относится к другому запросу')
    expected = _set_map(before)
    consistent = before == after and response.get('snapshot_set_id') == before['id']
    visited = set()
    uncertain_port = False
    if verdict == 'allowed' and not paths:
        raise NettraceError('NetTrace разрешил путь без описания шагов')
    for path in paths:
        if not isinstance(path, dict) or path.get('verdict') not in ('allowed', 'blocked', 'conditional', 'unknown') or not isinstance(path.get('hops'), list) or len(path['hops']) > 12:
            raise NettraceError('Некорректный вариант пути NetTrace')
        if path['verdict'] == 'allowed' and not path['hops']:
            raise NettraceError('NetTrace разрешил путь без описания шагов')
        for hop in path['hops']:
            if not isinstance(hop, dict) or not isinstance(hop.get('device'), dict):
                raise NettraceError('Некорректный шаг пути NetTrace')
            device_id = hop['device'].get('id')
            if not isinstance(device_id, str):
                raise NettraceError('Некорректный идентификатор устройства в пути NetTrace')
            packet = hop.get('packet_after')
            if not isinstance(packet, dict) or type(packet.get('destination_port')) is not int:
                uncertain_port = True
            visited.add(device_id)
            entry = expected.get(device_id)
            actual = hop.get('snapshots')
            if not entry or not isinstance(actual, dict) or any(
                name not in actual or _id(actual[name]) != _id(entry[field])
                for name, field in [('topology', 'topology_snapshot'), ('policy', 'policy_snapshot')]
            ):
                consistent = False
    used = response.get('snapshots')
    listed = set()
    if not isinstance(used, list):
        consistent = False
    else:
        for entry in used:
            if not isinstance(entry, dict):
                consistent = False
                continue
            device = entry.get('device')
            device_id = device.get('id') if isinstance(device, dict) else None
            if not isinstance(device_id, str) or device_id in listed:
                consistent = False
                continue
            listed.add(device_id)
            ref = expected.get(device_id)
            if not ref or any(field not in entry or _id(entry[field]) != _id(ref[field]) for field in ('topology_snapshot', 'policy_snapshot')):
                consistent = False
    consistent = consistent and visited <= listed
    warnings = []
    if not consistent:
        warnings.append('Фактические снимки расчёта не согласованы с выбранным набором. Итог не подтверждён.')
        verdict = 'unknown'
    if not response['complete'] or response['truncated']:
        warnings.append('NetTrace сообщил о неполном расчёте или усечении вариантов.')
        verdict = 'unknown' if verdict == 'blocked' else 'conditional' if verdict == 'allowed' else verdict
    if verdict == 'allowed' and (uncertain_port or any(path['verdict'] != 'allowed' for path in paths)):
        verdict = 'conditional'
        warnings.append('Разрешение не подтверждено для всех вариантов или порт после трансляции неизвестен.')
    # Even complete=true does not remove the documented permanent limitations.
    warnings.append('Проверен один IPv4-источник и прямое направление; исходный порт, обратный путь и состояние соединения не проверены.')
    if uncertain_port:
        warnings.append('Порт назначения после трансляции не определён.')
    return verdict, consistent, warnings


def evaluate(db: Session, evaluation_id: int, handle: JobHandle | None = None) -> dict[str, Any]:
    record = db.get(NettraceEvaluation, evaluation_id)
    if record is None:
        raise NettraceError('Расчёт не найден')
    generation, request = record.generation, record.request
    row = config(db, generation)
    with make_client(db, row, handle) as client:
        for attempt in range(2):
            before = snapshot_set(client.request('GET', '/snapshot-set'))
            if record.snapshot_set_id and record.snapshot_set_id != before['id']:
                raise NettraceError('Набор снимков публикации изменился. Обновите NetTrace и повторите проверку')
            cached = db.scalar(select(NettraceEvaluation).where(NettraceEvaluation.id != evaluation_id,
                NettraceEvaluation.generation == generation, NettraceEvaluation.request_hash == record.request_hash,
                NettraceEvaluation.snapshot_set_id == before['id'], NettraceEvaluation.consistent.is_(True),
                NettraceEvaluation.cache_source_id.is_(None), NettraceEvaluation.response.is_not(None),
                NettraceEvaluation.finished_at >= dt.datetime.now(dt.UTC)-dt.timedelta(minutes=15))
                .order_by(NettraceEvaluation.id.desc()).limit(1))
            cache_id = None
            try:
                if cached and cached.response is not None:
                    response = cached.response
                    cache_id = cached.id
                else:
                    response = client.request('POST', '/path-evaluations', body={**request, 'snapshot_set_id': before['id']})
                after = snapshot_set(client.request('GET', '/snapshot-set'))
                verdict, consistent, warnings = assess(before, after, response, request)
                if not consistent and not attempt:
                    continue
            except SnapshotChanged:
                if not attempt:
                    continue
                raise NettraceError('Набор снимков NetTrace повторно изменился. Повторите расчёт позже') from None
            if handle and handle.cancelled():
                raise JobCancelled()
            config(db, generation, locked=True)
            record.response, record.snapshot_set = response, before
            record.snapshot_set_id, record.verdict = before['id'], verdict
            record.consistent, record.warnings, record.cache_source_id = consistent, warnings, cache_id
            record.finished_at = dt.datetime.now(dt.UTC)
            db.commit()
            return {'evaluation_id': record.id, 'verdict': verdict, 'consistent': consistent, 'cached': cache_id is not None}
    raise NettraceError('Расчёт NetTrace не завершён')
