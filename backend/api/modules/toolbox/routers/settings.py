"""Blindspot rules: partial updates, optimistic concurrency and durable snapshots."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from api.audit import changes_summary
from api.db.base import get_db
from api.modules.toolbox.services import settings_store as store
from api.modules.toolbox.services.dictionaries import RulesError
from api.modules.toolbox.services.scrub import get_settings_row
from api.modules.toolbox.services.settings_store import ToolboxSettingsIn
from api.platform.services.access import Access, allows
from api.rbac import current_access
from api.settings import get_settings as app_settings

router = APIRouter(prefix='/settings', tags=['toolbox'])
STORE_ERROR = 'Хранилище копии правил недоступно или повреждено. Проверьте /data и перезагрузите настройки.'
CONFLICT = 'Настройки изменились. Перезагрузите страницу перед сохранением; списки не перезаписаны.'


def require_admin(access: Access) -> None:
    if not allows(access, 'toolbox', 'admin'):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail='нет доступа: toolbox, нужен уровень администратор')


def response(data):
    return ToolboxSettingsIn(**data, revision=store.revision(data))


@router.get('', response_model=ToolboxSettingsIn)
def get_settings(db: Session = Depends(get_db), access: Access = Depends(current_access)) -> ToolboxSettingsIn:
    require_admin(access)
    data_dir = app_settings().data_dir
    try:
        with store.guard(data_dir):
            row = get_settings_row(db)
            data = store.values(row)
            # Also protect rules saved before this feature was installed.
            with store.prepared(data_dir, data) as publish:
                publish()
            return response(data)
    except store.SettingsStoreError as exc:
        raise HTTPException(503, detail=STORE_ERROR) from exc


@router.put('', response_model=ToolboxSettingsIn)
def put_settings(
    payload: ToolboxSettingsIn, request: Request, db: Session = Depends(get_db), access: Access = Depends(current_access),
) -> ToolboxSettingsIn:
    require_admin(access)
    data_dir = app_settings().data_dir
    try:
        with store.guard(data_dir):
            row = get_settings_row(db)
            db.refresh(row, with_for_update=True)
            before = store.values(row)
            data = {**before, **payload.model_dump(exclude_unset=True, exclude={'revision'})}
            try:
                store.validate(data)
            except RulesError as exc:
                raise HTTPException(422, detail=str(exc)) from None
            changes_lists = any(before[name] != data[name] for name in ('words', 'subnets'))
            if ((payload.revision is not None and payload.revision != store.revision(before))
                    or (payload.revision is None and changes_lists and (before['words'] or before['subnets']))):
                raise HTTPException(409, detail=CONFLICT)
            changed = [name for name in store.FIELDS if before[name] != data[name]]
            with store.prepared(data_dir, data) as publish:
                for name in store.FIELDS:
                    setattr(row, name, data[name])
                db.commit()
                publish()
            request.state.audit_summary = changes_summary(changed)
            return response(data)
    except store.SettingsStoreError as exc:
        raise HTTPException(503, detail=STORE_ERROR) from exc
