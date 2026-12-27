"""NetTrace settings, inventory and queued path evaluations."""
from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import Field, SecretStr, ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from api.crypto import encrypt
from api.db.models import AppUser
from api.deps import get_current_user
from api.modules.radar import clusters
from api.modules.radar.firewall_access import FirewallPolicy
from api.modules.radar.firewall_store import legacy_access, rule_page
from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    NettraceEvaluation,
    NettraceSnapshot,
    PublicationAccess,
)
from api.modules.radar.nettrace_client import (
    NettraceError,
    NettraceHttpError,
    PathRequest,
    StrictModel,
    snapshot_set,
    tls_context,
    validate_url,
)
from api.modules.radar.nettrace_service import (
    config,
    connection_ready,
    make_client,
    request_hash,
    saved_snapshot,
)
from api.modules.radar.paths import port_ranges, public_source, publication_interfaces
from api.platform.radar_bundle.runtime import radar_db
from api.platform.services.access import Access, allows
from api.platform.sync_queue import service as queue
from api.platform.sync_queue.models import SyncRun, SyncStep
from api.rbac import current_access
from api.settings import get_settings

router = APIRouter(prefix='/nettrace', tags=['radar'])
DB = Annotated[Session, Depends(radar_db)]
Rights = Annotated[Access, Depends(current_access)]
User = Annotated[AppUser, Depends(get_current_user)]


def admin(access: Access) -> None:
    if not allows(access, 'radar', 'admin'):
        raise HTTPException(403, 'Нужны права администратора Радара')


class SettingsIn(StrictModel):
    url: str = Field(default='', max_length=1024)
    api_token: SecretStr | None = None
    ca_pem: str = Field(default='', max_length=65536)
    enabled: bool = False
    clear_token: bool = False


def settings_view(row: NettraceConfig | None) -> dict[str, Any]:
    return {'url': row.url if row else '', 'api_token_set': bool(row and row.token_encrypted),
            'ca_pem': row.ca_pem if row else '', 'enabled': row.enabled if row else False,
            'generation': row.generation if row else 0}


@router.get('/settings')
def settings(db: DB, access: Rights) -> dict[str, Any]:
    admin(access)
    return settings_view(db.get(NettraceConfig, 1))


@router.put('/settings')
def save_settings(payload: SettingsIn, request: Request, db: DB, access: Rights) -> dict[str, Any]:
    admin(access)
    try:
        url = validate_url(payload.url.strip()) if payload.url.strip() else ''
        tls_context(payload.ca_pem)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    token = payload.api_token.get_secret_value() if payload.api_token else ''
    if token and (len(token) > 8192 or not re.fullmatch(r'ntk_[A-Za-z0-9_-]+', token)):
        raise HTTPException(422, 'Неверный формат API-ключа NetTrace')
    if token and payload.clear_token:
        raise HTTPException(422, 'Нельзя одновременно заменить и удалить ключ')
    if token and not get_settings().session_secret:
        raise HTTPException(503, 'Не настроен ключ шифрования STools')
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('radar_nettrace_config'))"))
    row = db.get(NettraceConfig, 1, with_for_update=True)
    if row is None:
        row = NettraceConfig(id=1, url='', token_encrypted='', ca_pem='', enabled=False, generation=0)
        db.add(row)
    if row.token_encrypted and row.url != url and not token and not payload.clear_token:
        raise HTTPException(422, 'При смене адреса NetTrace введите ключ заново или удалите старый')
    if payload.enabled and (not url or (not token and (not row.token_encrypted or payload.clear_token))):
        raise HTTPException(422, 'Для подключения нужны адрес и API-ключ NetTrace')
    changed = row.url != url or row.ca_pem != payload.ca_pem or row.enabled != payload.enabled or bool(token) or payload.clear_token
    if changed:
        row.generation += 1
        row.latest_snapshot_id, row.synced_at = None, None
    row.url, row.ca_pem, row.enabled = url, payload.ca_pem, payload.enabled
    if token:
        row.token_encrypted = encrypt(token)
    elif payload.clear_token:
        row.token_encrypted = ''
    db.commit()
    request.state.audit_summary = 'Настройки подключения NetTrace обновлены; секрет не отображается'
    return settings_view(row)


@router.post('/test')
def test_connection(db: DB, access: Rights) -> dict[str, Any]:
    admin(access)
    try:
        row = config(db)
        generation = row.generation
        with make_client(db, row) as client:
            snap = snapshot_set(client.request('GET', '/snapshot-set'))
            # Probe NAT scope without calculating or claiming path:evaluate scope.
            client.request('GET', '/devices', params={'limit': 1, 'offset': 0})
            firewall_scope = 'unknown'
            if snap['devices']:
                from uuid import UUID
                device_id = str(UUID(snap['devices'][0]['device']['id']))
                client.request('GET', f'/devices/{device_id}/nat-rules', params={'limit': 1, 'offset': 0})
                try:
                    client.request('GET', f'/devices/{device_id}/firewall-rules',
                                   params={'limit': 1, 'offset': 0, 'snapshot_set_id': snap['id']})
                    firewall_scope = 'ok'
                except NettraceHttpError as exc:
                    if exc.status_code not in (403, 404):
                        raise
                    firewall_scope = 'no_scope' if exc.status_code == 403 else 'unavailable'
        config(db, generation)
        return {'ok': True, 'devices': len(snap['devices']), 'snapshot_set_id': snap['id'],
                'firewall_scope': firewall_scope,
                'message': 'Подключение проверено. Право path:evaluate проверяется при первом расчёте.'}
    except (NettraceError, ValueError):
        raise HTTPException(400, 'Проверка NetTrace не прошла. Проверьте адрес, TLS, ключ и права nat:read; расчёты требуют path:evaluate') from None


@router.post('/sync', status_code=202)
def sync(db: DB, access: Rights, user: User) -> dict[str, int]:
    try:
        config(db)
    except NettraceError as exc:
        raise HTTPException(400, str(exc)) from None
    run = queue.enqueue(db, [{'key': 'radar/nettrace_sync/0'}], actor=user.login, user_id=user.id, access=access)
    return {'run_id': run.id}


@router.get('/inventory')
def inventory(db: DB, q: str = Query('', max_length=255), offset: int = Query(0, ge=0),
              limit: int = Query(50, ge=1, le=100)) -> dict[str, Any]:
    row = db.get(NettraceConfig, 1)
    snap = saved_snapshot(db, row)
    if not snap or not row:
        return {'configured': connection_ready(row), 'snapshot': None, 'total': 0, 'items': []}
    groups = clusters.directory(db, row)['groups']
    if groups:
        total, items = clusters.inventory_page(db, snap, groups, q, offset, limit)
    else:
        query = select(NettraceDevice).where(NettraceDevice.snapshot_id == snap.id, NettraceDevice.name.icontains(q, autoescape=True))
        total = db.scalar(select(func.count()).select_from(query.subquery()))
        devices = db.scalars(query.order_by(NettraceDevice.name, NettraceDevice.id).limit(limit).offset(offset)).all()
        items = [clusters.summary(d) for d in devices]
    return {'configured': connection_ready(row), 'snapshot': {'id': snap.id, 'snapshot_set_id': snap.snapshot_set_id,
            'collected_at': snap.collected_at, 'checked_at': row.synced_at, 'source': snap.snapshot_set, 'warnings': snap.warnings},
            'total': total, 'items': items}


@router.get('/clusters')
def cluster_directory(db: DB) -> dict[str, Any]:
    cfg = db.get(NettraceConfig, 1)
    snap = saved_snapshot(db, cfg)
    devices = db.execute(select(NettraceDevice.device_id, NettraceDevice.name)
                         .where(NettraceDevice.snapshot_id == snap.id)
                         .order_by(NettraceDevice.name, NettraceDevice.device_id)).all() if snap else []
    return {**clusters.directory(db, cfg), 'snapshot_id': snap.id if snap else None,
            'devices': [{'id': d.device_id, 'name': d.name} for d in devices]}


@router.put('/clusters')
def save_clusters(payload: clusters.ClusterUpdate, db: DB, user: User, request: Request) -> dict[str, Any]:
    cfg = db.get(NettraceConfig, 1, with_for_update=True)
    if not cfg or not saved_snapshot(db, cfg):
        raise HTTPException(409, 'Нет текущего снимка NetTrace.')
    clusters.save(db, cfg, payload, user.login)
    request.state.audit_summary = 'Обновлён состав кластеров NetTrace'
    return cluster_directory(db)



@router.get('/snapshots/{snapshot_id}/devices/{device_id}')
def saved_device(snapshot_id: int, device_id: str, db: DB, offset: int = Query(0, ge=0),
                 limit: int = Query(20, ge=1, le=100)) -> dict[str, Any]:
    query = text("""
        SELECT s.id AS snapshot_id, s.snapshot_set_id, s.generation, s.collected_at, d.name, d.device_id,
               d.document #>> '{publications_meta,status}' AS status,
               d.document #>> '{publications_meta,snapshot,id}' AS policy_id,
               CASE WHEN jsonb_typeof(d.document->'publications') = 'array'
                    THEN jsonb_array_length(d.document->'publications') END AS total,
               CASE WHEN jsonb_typeof(d.document->'publications') = 'array'
                    THEN jsonb_path_query_array(d.document->'publications', CAST(:page AS jsonpath))
                    ELSE '[]'::jsonb END AS items
        FROM radar_nettrace_snapshot s JOIN radar_nettrace_device d ON d.snapshot_id = s.id
        WHERE s.id = :snapshot_id AND d.device_id = :device_id LIMIT 2
    """)
    rows = db.execute(query, {'snapshot_id': snapshot_id, 'device_id': device_id,
                              'page': f'$[{offset} to {offset + limit - 1}]'}).mappings().all()
    if len(rows) != 1:
        raise HTTPException(404, 'Устройство отсутствует или неоднозначно в выбранном снимке NetTrace')
    result = dict(rows[0])
    fields = ('external', 'internal', 'ports', 'protocol', 'kind', 'nat_rule_id')
    result['items'] = [{k: row[k] for k in fields if k in row} for row in result['items'] if isinstance(row, dict)]
    return result


@router.get('/devices/{device_id}')
def device(device_id: int, db: DB, grouped: bool = False) -> dict[str, Any]:
    row = db.get(NettraceConfig, 1)
    item = db.get(NettraceDevice, device_id)
    snap = saved_snapshot(db, row)
    if not item or not snap or item.snapshot_id != snap.id:
        raise HTTPException(404, 'Устройство отсутствует в текущей синхронизации')
    if grouped:
        for group in clusters.directory(db, row)['groups']:
            if item.device_id in group['members']:
                members = list(db.scalars(select(NettraceDevice).where(NettraceDevice.snapshot_id == snap.id,
                                          NettraceDevice.device_id.in_(group['members'])).order_by(NettraceDevice.id)))
                return clusters.merged(members, group['name'], detail=True)[1]
    return item.document


@router.get('/devices/{device_id}/firewall-rules')
def firewall_rules(device_id: int, db: DB, q: str = Query('', max_length=255),
                   offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100),
                   rule_id: str | None = Query(None, max_length=255)) -> dict[str, Any]:
    device = db.execute(select(NettraceDevice.name, NettraceDevice.device_id, NettraceSnapshot.snapshot_set_id,
                               NettraceDevice.document['firewall']).join(NettraceSnapshot)
                        .where(NettraceDevice.id == device_id)).one_or_none()
    if device is None:
        raise HTTPException(404, 'Устройство отсутствует в сохранённых снимках NetTrace')
    name, external_id, snapshot_set_id, meta = device
    return {'status': 'not_collected', 'rules_meta': {}, 'objects_meta': {}, **(meta or {}),
            'device': {'id': external_id, 'name': name}, 'snapshot_set_id': snapshot_set_id,
            **rule_page(db, device_id, q, offset, limit, rule_id)}


@router.post('/evaluations', status_code=202)
def create_evaluation(payload: PathRequest, db: DB, access: Rights, user: User) -> dict[str, int]:
    try:
        cfg = config(db)
    except NettraceError as exc:
        raise HTTPException(400, str(exc)) from None
    return _enqueue(payload, cfg, db, access, user)


def _enqueue(payload: PathRequest, cfg: NettraceConfig, db: Session, access: Access, user: AppUser,
             expected_set: str = '') -> dict[str, int]:
    body = payload.model_dump(mode='json', exclude_none=True)
    item = NettraceEvaluation(generation=cfg.generation, request=body, request_hash=request_hash(body), snapshot_set_id=expected_set)
    db.add(item)
    db.flush()
    run = queue.enqueue(db, [{'key': f'radar/nettrace_path/{item.id}'}], actor=user.login, user_id=user.id, access=access)
    item.run_id = run.id
    db.commit()
    return {'id': item.id, 'run_id': run.id}


def evaluation_view(db: Session, item: NettraceEvaluation, *, full: bool = False) -> dict[str, Any]:
    packaged = bool(db.info.get('radar_package'))
    step = None if packaged else db.scalar(select(SyncStep).where(
        SyncStep.key == f'radar/nettrace_path/{item.id}').order_by(SyncStep.id.desc()).limit(1))
    run = db.get(SyncRun, step.run_id) if step else None
    row = db.get(NettraceConfig, 1)
    result = {'id': item.id, 'request': item.request, 'created_at': item.created_at, 'finished_at': item.finished_at,
              'run_id': None if packaged else run.id if run else item.run_id, 'status': run.status if run else 'done' if item.response else 'failed',
              'message': step.message if step else '', 'verdict': item.verdict, 'consistent': item.consistent,
              'snapshot_set_id': item.snapshot_set_id, 'warnings': item.warnings, 'cached_from': item.cache_source_id,
              'connection_changed': not row or row.generation != item.generation}
    if full:
        result.update(response=item.response, snapshot_set=item.snapshot_set)
        snapshot_id = db.scalar(select(NettraceSnapshot.id).where(
            NettraceSnapshot.generation == item.generation, NettraceSnapshot.snapshot_set_id == item.snapshot_set_id
        ).order_by(NettraceSnapshot.id.desc()).limit(1))
        result['device_rows'] = dict(db.execute(select(NettraceDevice.device_id, NettraceDevice.id)
                                                .where(NettraceDevice.snapshot_id == snapshot_id)).all())
    return result


@router.get('/evaluations')
def evaluations(db: DB, offset: int = Query(0, ge=0)) -> dict[str, Any]:
    rows = db.scalars(select(NettraceEvaluation).order_by(NettraceEvaluation.id.desc()).limit(20).offset(offset)).all()
    total = db.scalar(select(func.count()).select_from(NettraceEvaluation))
    return {'items': [evaluation_view(db, row) for row in rows], 'total': total}


@router.get('/evaluations/{evaluation_id}')
def evaluation(evaluation_id: int, db: DB) -> dict[str, Any]:
    row = db.get(NettraceEvaluation, evaluation_id)
    if row is None:
        raise HTTPException(404, 'Расчёт не найден')
    return evaluation_view(db, row, full=True)

class InternetCheck(StrictModel):
    source: str = Field(max_length=15)
    interface: str = Field(min_length=1, max_length=255)
    protocol: Literal['tcp', 'udp']
    port: int = Field(ge=1, le=65535, strict=True)


def _internet_publication(db: Session, device_id: int, index: int, *, lock: bool = False) -> tuple[NettraceConfig, NettraceSnapshot, NettraceDevice, dict[str, Any], dict[str, str]]:
    cfg = db.get(NettraceConfig, 1, with_for_update=lock)
    device = db.get(NettraceDevice, device_id)
    snap = saved_snapshot(db, cfg)
    if not cfg or not snap or not device or device.snapshot_id != snap.id:
        raise HTTPException(409, 'Публикации изменились. Откройте актуальный обзор.')
    pubs = device.document.get('publications', [])
    if not 0 <= index < len(pubs) or device.document.get('publications_meta', {}).get('status') != 'ok':
        raise HTTPException(404, 'Публикация отсутствует в снимке')
    pub = pubs[index]
    return cfg, snap, device, pub, publication_interfaces(pub, device.document.get('interfaces', []))


@router.get('/publications/{device_id}/{index}/internet')
def internet_publication(device_id: int, index: int, db: DB) -> dict[str, Any]:
    cfg, snap, device, pub, interfaces = _internet_publication(db, device_id, index)
    ranges = port_ranges(pub.get('ports')) or []
    request = NettraceEvaluation.request
    rows = db.scalars(select(NettraceEvaluation).where(
        NettraceEvaluation.generation == cfg.generation, NettraceEvaluation.snapshot_set_id == snap.snapshot_set_id,
        request['source']['entry_device_id'].as_string() == device.device_id,
        request['destination']['address'].as_string() == pub.get('external'),
        request['source']['entry_interface'].as_string().in_(interfaces.keys()),
    ).order_by(NettraceEvaluation.id.desc()).limit(50)).all() if interfaces and ranges else []
    recent = []
    for row in rows:
        flow = row.request
        if (public_source(flow['source']['address']) and pub.get('protocol') in ('any', flow['protocol'])
                and any(lo <= flow['destination']['port'] <= hi for lo, hi in ranges)):
            recent.append(evaluation_view(db, row))
            if len(recent) == 10:
                break
    assessment = db.get(PublicationAccess, (device.id, index))
    access = assessment.data if assessment else {}
    if not access.get('ingress_status'):
        access = legacy_access(access, pub, FirewallPolicy({}, device.document.get('interfaces') or []))
    return {'configured': connection_ready(cfg), 'device_id': device.device_id, 'device_name': clusters.display_name(db, cfg, device), 'source_device_name': device.name, 'publication': pub, 'snapshot_set_id': snap.snapshot_set_id,
            'firewall_access': access,
            'interfaces': interfaces, 'known_ports': bool(ranges), 'recent': recent}


@router.post('/publications/{device_id}/{index}/internet', status_code=202)
def check_internet(device_id: int, index: int, payload: InternetCheck, db: DB, access: Rights, user: User) -> dict[str, int]:
    cfg, snap, device, pub, interfaces = _internet_publication(db, device_id, index, lock=True)
    if not connection_ready(cfg):
        raise HTTPException(409, 'Для нового расчёта требуется активное подключение NetTrace')
    if not public_source(payload.source):
        raise HTTPException(422, 'Укажите один публичный IPv4 источника в интернете')
    if payload.interface not in interfaces:
        raise HTTPException(422, 'Выберите внешний входной интерфейс этой публикации')
    if pub.get('protocol') not in ('any', payload.protocol) or not any(
            lo <= payload.port <= hi for lo, hi in port_ranges(pub.get('ports')) or []):
        raise HTTPException(422, 'Протокол или порт не входит в эту публикацию')
    try:
        request = PathRequest.model_validate({'source': {'address': payload.source, 'entry_device_id': device.device_id,
            'entry_interface': payload.interface}, 'destination': {'address': pub['external'], 'port': payload.port},
            'protocol': payload.protocol})
    except (ValidationError, KeyError):
        raise HTTPException(422, 'Для расчёта нужен одиночный IPv4 назначения и идентификатор firewall') from None
    return _enqueue(request, cfg, db, access, user, snap.snapshot_set_id)
