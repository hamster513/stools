"""Private settings for the data-only update channel."""
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.modules.vm.services.remote_settings import (
    KEY,
    RemoteSettings,
    applied_data,
    cached_catalog,
    load_remote_settings,
    merged,
)
from api.modules.vm.services.remote_transport import RemoteClient
from api.platform.secret_fields import put_setting
from api.secret_route import SecretFormRoute

router = APIRouter(prefix="/updates", tags=["settings"], route_class=SecretFormRoute)


@router.get("")
def settings(db: Session = Depends(get_db)) -> dict:
    config = load_remote_settings(db)
    return {**config.view(), "applied": applied_data(db), "info": cached_catalog(db, config)}


def probe(db: Session, config: RemoteSettings, *, remember: bool = False) -> dict[str, Any]:
    with RemoteClient(db, config, remember=remember) as remote:
        return remote.summary()


@router.post("/test")
def test(payload: RemoteSettings, db: Session = Depends(get_db)) -> dict:
    try:
        return probe(db, merged(db, payload))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@router.put("")
def save(payload: RemoteSettings, request: Request, db: Session = Depends(get_db),
         user: AppUser = Depends(get_current_user)) -> dict:
    try:
        config = merged(db, payload)
        info = probe(db, config, remember=True) if config.mode == "server" else None
        put_setting(db, KEY, config.model_dump_json(), user.login)
        request.state.audit_summary = "Изменён способ получения обновлений: " + config.mode
        return {**settings(db), "info": info}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
