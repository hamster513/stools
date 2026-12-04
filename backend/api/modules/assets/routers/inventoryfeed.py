"""Domain-authenticated InventoryFeed connections; secrets never enter responses."""
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.crypto import encrypt
from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.modules.assets.core.inventoryfeed import FeedError, FeedIn, fetch
from api.modules.assets.models import AssetInventoryFeed
from api.modules.assets.services.inventoryfeed import FeedBusy, settings, start_feed
from api.platform.schedule_views import schedule_view
from api.platform.scheduler import PlatformSchedule, delete_schedule

router = APIRouter(prefix='/inventoryfeed', tags=['assets'])


def _row(db: Session, feed_id: int) -> AssetInventoryFeed:
    row = db.get(AssetInventoryFeed, feed_id)
    if row is None:
        raise HTTPException(404, 'Подключение InventoryFeed не найдено')
    return row


def _view(db: Session, row: AssetInventoryFeed) -> dict:
    schedule = db.get(PlatformSchedule, row.schedule_id) if row.schedule_id else None
    return {**{key: getattr(row, key) for key in FeedIn.model_fields if key != 'password'},
            'id': row.id, 'password_set': bool(row.password), 'last_run_at': row.last_run_at,
            'schedule': schedule_view(schedule) if schedule else None}


def _fill(row: AssetInventoryFeed, payload: FeedIn):
    # Old clients may omit the field on PUT. An explicit empty list must never widen the query.
    if (row.id is None or 'host_prefixes' in payload.model_fields_set) and not payload.host_prefixes:
        raise HTTPException(422, 'Префиксы хостов: укажите хотя бы один префикс')
    if row.password and not payload.password and any(getattr(row, key) != getattr(payload, key)
            for key in ('host', 'port', 'database', 'realm', 'username', 'kdc', 'verify_tls')):
        raise HTTPException(422, 'При смене сервера, домена, KDC, TLS или учётки введите пароль заново')
    if not row.password and not payload.password:
        raise HTTPException(422, 'Введите пароль доменной учётной записи')
    exclude = {'password'}
    if row.id is not None and 'host_prefixes' not in payload.model_fields_set:
        exclude.add('host_prefixes')
    for key, value in payload.model_dump(exclude=exclude).items():
        setattr(row, key, value)
    if payload.password:
        row.password = encrypt(payload.password)


@router.get('')
def list_feed(db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)):
    return [_view(db, row) for row in db.scalars(select(AssetInventoryFeed).order_by(AssetInventoryFeed.id))]


@router.post('', status_code=201)
def create(payload: FeedIn, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)):
    row = AssetInventoryFeed()
    _fill(row, payload)
    db.add(row)
    db.commit()
    return _view(db, row)


@router.put('/{feed_id}')
def update(feed_id: int, payload: FeedIn, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)):
    row = _row(db, feed_id)
    _fill(row, payload)
    db.commit()
    return _view(db, row)


@router.delete('/{feed_id}', status_code=204)
def remove(feed_id: int, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)):
    row = _row(db, feed_id)
    schedules = list(db.scalars(select(PlatformSchedule.id).where(
        PlatformSchedule.module == 'assets', PlatformSchedule.kind == 'inventoryfeed', PlatformSchedule.target_id == feed_id)))
    if row.schedule_id and row.schedule_id not in schedules:
        schedules.append(row.schedule_id)
    row.schedule_id = None
    db.flush()
    for schedule_id in schedules:
        delete_schedule(db, schedule_id)
    db.delete(row)
    db.commit()
    return Response(status_code=204)


def _probe(db: Session, feed_id: int, mode):
    cfg = settings(_row(db, feed_id))
    db.commit()
    try:
        return fetch(cfg, mode)
    except FeedError as exc:
        raise HTTPException(502, str(exc)) from None


@router.post('/{feed_id}/check')
def check(feed_id: int, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)):
    result = _probe(db, feed_id, 'check')
    return {'authentication': result['authentication'], 'has_rows': bool(result['rows'])}


@router.post('/{feed_id}/preview')
def preview(feed_id: int, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)):
    return _probe(db, feed_id, 'preview')


@router.post('/{feed_id}/run', status_code=202)
def run(feed_id: int, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)):
    try:
        return {'job_id': start_feed(db, _row(db, feed_id), user.login)}
    except (FeedBusy, FeedError) as exc:
        raise HTTPException(409, str(exc)) from None
