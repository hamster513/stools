"""InventoryFeed → observations, using the shared matching and merge identities."""
from __future__ import annotations

import re
import threading
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from api.crypto import decrypt
from api.jobs import JobCancelled, JobHandle, active_job, run_job, start_job
from api.modules.assets.core.inventoryfeed import COLUMNS, FeedError, FeedIn, fetch
from api.modules.assets.core.matching import Observed, is_ip, normalize_name
from api.modules.assets.findings_adapter import reconcile
from api.modules.assets.models import Asset, AssetInventoryFeed, AssetJob, AssetObservation
from api.modules.assets.services.assets import MatchIndex, apply_observation, recompute
from api.modules.assets.services.networks import load_networks
from api.modules.assets.services.sync import sync_lock
from api.platform.diagnostics.sync_guard import diagnostic_sync_guard
from api.platform.scheduler import PlatformSchedule
from api.timeutil import utcnow

_start_lock = threading.Lock()


class FeedBusy(Exception):
    pass


def settings(row: AssetInventoryFeed) -> FeedIn:
    return FeedIn(**{key: decrypt(row.password) if key == 'password' else getattr(row, key)
                     for key in FeedIn.model_fields})


def observations(feed_id: int, cfg: FeedIn, rows: list[dict[str, str]], at) -> list[Observed]:
    if not rows:
        raise FeedError('InventoryFeed вернул пустую выборку: активы не изменены. Проверьте фильтры и права на представление')
    grouped: dict[str, set[tuple[str, ...]]] = defaultdict(set)
    for row in rows:
        host = row['HostName'].strip().rstrip('.').lower()
        if is_ip(host) or len(host) > 253 or not re.fullmatch(r'[a-z0-9_][a-z0-9_.-]*', host):
            raise FeedError('InventoryFeed: пустой или некорректный HostName; импорт остановлен без изменений')
        grouped[host].add(tuple(row.get(key, '') for key in COLUMNS))
    found = []
    for host, values in sorted(grouped.items()):
        name, domain = normalize_name(host)
        raw = [dict(zip(COLUMNS, value, strict=True)) for value in sorted(values)]
        operating_systems = {row['OStype'] for row in raw if row['OStype']}
        os_name = next(iter(operating_systems)) if len(operating_systems) == 1 else ''
        if len(os_name) > 255:
            raise FeedError('InventoryFeed: OStype длиннее 255 символов; импорт остановлен')
        found.append(Observed(source='inventoryfeed', source_key=f'{feed_id}:{host}', name=name,
                              fqdn=host if domain else '', domain=domain, os=os_name, seen_at=at,
                              extra={'connection_id': feed_id, 'title': cfg.title or cfg.host,
                                     'server': cfg.host, 'database': cfg.database,
                                     'view': 'dbo.vi_ServersForITSecFeed', 'rows': raw}))
    return found


def run_feed(db: Session, handle: JobHandle, feed_id: int) -> dict[str, int]:
    row = db.get(AssetInventoryFeed, feed_id)
    if row is None or not row.enabled:
        raise FeedError('Подключение InventoryFeed отключено или удалено')
    cfg, started = settings(row), utcnow()
    handle.stage('read', message='InventoryFeed: Kerberos и чтение SQL')

    def checkpoint():
        if handle.cancelled():
            raise JobCancelled()

    result = fetch(cfg, 'import', checkpoint)
    if result.get('truncated'):
        raise FeedError('InventoryFeed: неполная выгрузка; активы не изменены')
    found = observations(feed_id, cfg, result['rows'], started)
    handle.stage('write', total=len(found), message='InventoryFeed: сопоставление хостов')
    with sync_lock(db, wait=True), diagnostic_sync_guard(db):
        row = db.get(AssetInventoryFeed, feed_id, populate_existing=True, with_for_update=True)
        if row is None or settings(row) != cfg or not row.enabled:
            raise FeedError('Настройки InventoryFeed изменились во время чтения; результаты не записаны')
        checkpoint()
        networks, index = load_networks(db), MatchIndex.load(db)
        counts = {'rows': len(result['rows']), 'hosts': len(found), 'new': 0, 'matched': 0, 'gone': 0}
        for i, obs in enumerate(found, 1):
            _, rule = apply_observation(db, obs, networks=networks, index=index)
            counts['matched' if rule else 'new'] += 1
            if i % 100 == 0:
                handle.report_progress(i, len(found), f'InventoryFeed: {i} из {len(found)}')
                checkpoint()
        present = {obs.source_key for obs in found}
        touched = set()
        old = db.scalars(select(AssetObservation).where(
            AssetObservation.source == 'inventoryfeed', AssetObservation.source_key.startswith(f'{feed_id}:'),
            AssetObservation.gone_at.is_(None)))
        for obs in old:
            if obs.source_key not in present:
                obs.gone_at = started
                touched.add(obs.asset_id)
                counts['gone'] += 1
        db.flush()
        for asset_id in touched:
            asset = db.get(Asset, asset_id)
            if asset:
                recompute(db, asset, networks)
        checkpoint()
        row.last_run_at = started
        job = db.get(AssetJob, handle.id)
        job.result = counts
        db.commit()
        reconcile(db, f'InventoryFeed, задача #{handle.id}')
    handle.stage('done', message=f"InventoryFeed: хостов {counts['hosts']}, новых {counts['new']}, пропало {counts['gone']}")
    return counts


def spawn(fn):
    threading.Thread(target=fn, name='stools-inventoryfeed', daemon=True).start()


def start_feed(db: Session, row: AssetInventoryFeed, actor: str) -> int:
    if not row.enabled:
        raise FeedError('Подключение InventoryFeed выключено')
    with _start_lock:
        if active_job(db, AssetJob, ('inventoryfeed',)) is not None:
            raise FeedBusy('Уже выполняется импорт InventoryFeed')
        feed_id = row.id
        job_id = start_job(db, AssetJob, 'inventoryfeed', actor, message=row.title or row.host)
    spawn(lambda: run_job(AssetJob, job_id, lambda session, handle: run_feed(session, handle, feed_id)))
    return job_id


def schedule_handler(db: Session, schedule: PlatformSchedule) -> int | None:
    row = db.get(AssetInventoryFeed, schedule.target_id)
    if row is None or not row.enabled:
        schedule.enabled = False
        return None
    try:
        return start_feed(db, row, 'расписание')
    except FeedBusy:
        return None
