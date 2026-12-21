"""Management of the TheWASP service account. User sessions are independent."""
import secrets
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy.orm import Session

from api import irp_config as config
from api.db.models import AppUser
from api.deps import get_current_user, get_db
from api.platform.secret_fields import put_setting
from api.secret_route import SecretFormRoute
from api.settings import get_settings

router = APIRouter(prefix="/thewasp", tags=["settings"], route_class=SecretFormRoute)


class AccessView(BaseModel):
    source: Literal["environment", "database"]
    revision: str
    has_token: bool
    token_changed_at: datetime | None
    scopes: list[config.Scope]
    available_scopes: tuple[config.Scope, ...] = config.SCOPES


class Change(BaseModel, extra="forbid"):
    revision: str = Field(min_length=1, max_length=64)
    scopes: list[config.Scope] = Field(max_length=len(config.SCOPES))


class Manual(Change):
    token: SecretStr = Field(default=SecretStr(""), max_length=2048, repr=False)


class Generated(AccessView):
    token: str = Field(repr=False)


@router.get("")
def get_access(db: Session = Depends(get_db)) -> AccessView:
    active = config.load(db, get_settings())
    return AccessView(
        source="environment" if active.revision == "environment" else "database",
        revision=active.revision, has_token=bool(active.settings.irp_service_token),
        token_changed_at=active.token_changed_at, scopes=active.scopes,
    )


def _save(payload: Change, request: Request, db: Session, user: AppUser, token: str) -> AccessView:
    if token and (not token.isascii() or not token.isprintable() or " " in token):
        raise HTTPException(422, "Токен должен содержать только печатные символы ASCII без пробелов.")
    current = config.load(db, get_settings(), lock=True)
    if current.revision != payload.revision:
        raise HTTPException(409, "Настройки TheWASP уже изменены. Обновите форму.")
    row, summary = config.prepare(current, payload.scopes, token)
    put_setting(db, config.KEY, row.model_dump_json(), user.login)
    request.state.audit_summary = summary
    config.policy_changed.set()
    return AccessView(
        source="database", revision=row.revision, has_token=bool(row.token),
        token_changed_at=row.token_changed_at, scopes=row.scopes,
    )


@router.put("")
def save_access(payload: Manual, request: Request, db: Session = Depends(get_db),
                user: AppUser = Depends(get_current_user)) -> AccessView:
    return _save(payload, request, db, user, payload.token.get_secret_value())


@router.post("/generate")
def generate(payload: Change, request: Request, db: Session = Depends(get_db),
             user: AppUser = Depends(get_current_user)) -> Generated:
    """Replace the bearer and return the new value once, after the commit."""
    token = secrets.token_urlsafe(32)
    view = _save(payload, request, db, user, token)
    return Generated(**view.model_dump(), token=token)
