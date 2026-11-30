"""Radar settings, queued ScanFactory imports and the local host inventory."""
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from api.modules.radar import scanfactory as sf
from api.modules.radar.nettrace_router import DB, Rights, User, admin
from api.platform.sync_queue import service as queue
from api.secret_route import SecretFormRoute

router = APIRouter(prefix='/scanfactory', tags=['radar'], route_class=SecretFormRoute)


@router.get('/settings')
def settings(db: DB, access: Rights) -> dict[str, Any]:
    admin(access)
    return sf.view(db)


@router.put('/settings')
def save_settings(payload: sf.ConnectionForm, request: Request, db: DB, access: Rights, user: User) -> dict[str, Any]:
    admin(access)
    try:
        sf.save(db, payload, user.login)
    except sf.ScanFactoryError as exc:
        raise HTTPException(422, str(exc)) from None
    request.state.audit_summary = 'Настройки ScanFactory сохранены'
    return sf.view(db)


@router.post('/test')
def check_connection(db: DB, access: Rights) -> dict[str, str]:
    admin(access)
    try:
        cfg = sf.connection(db)
        db.commit()
        sample = sf.fetch(cfg, limit=1)
        if sf.connection(db)['generation'] != cfg['generation']:
            raise sf.ScanFactoryError('Настройки подключения уже изменились')
    except sf.ScanFactoryError as exc:
        raise HTTPException(400, str(exc)) from None
    return {'project': sample['project']}


@router.post('/sync', status_code=202)
def sync(db: DB, access: Rights, user: User) -> dict[str, int]:
    try:
        sf.connection(db)
    except sf.ScanFactoryError as exc:
        raise HTTPException(400, str(exc)) from None
    run = queue.enqueue(db, [{'key': 'radar/scanfactory_sync/0'}], actor=user.login, user_id=user.id, access=access)
    return {'run_id': run.id}


@router.get('/hosts')
def hosts(db: DB, q: str = Query('', max_length=64), offset: int = Query(0, ge=0),
          limit: int = Query(50, ge=1, le=100)) -> dict[str, Any]:
    return sf.inventory(db, q.strip(), offset, limit)
