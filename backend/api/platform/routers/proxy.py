"""Administrator-managed egress for external integrations."""
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.outbound_proxy import ProxyUpdate, ProxyView, load_proxy, save_proxy
from api.secret_route import SecretFormRoute
from kbaudit.outbound_http import client_options, proxy_error_message

router = APIRouter(prefix="/proxy", tags=["settings"], route_class=SecretFormRoute)


@router.get("", response_model=ProxyView)
def get_proxy(db: Session = Depends(get_db)) -> ProxyView:
    return load_proxy(db).view()


@router.put("", response_model=ProxyView)
def update_proxy(payload: ProxyUpdate, request: Request, db: Session = Depends(get_db),
                 user: AppUser = Depends(get_current_user)) -> ProxyView:
    try:
        result = save_proxy(db, payload, user.login)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    request.state.audit_summary = "Настройки исходящего прокси сохранены"
    return result


@router.post("/test")
def test_proxy(db: Session = Depends(get_db)) -> dict[str, bool]:
    try:
        proxy = load_proxy(db).url_for()
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if proxy is None:
        raise HTTPException(422, "Включите и сохраните прокси перед проверкой")
    try:
        with httpx.Client(**client_options(proxy), timeout=8) as client:
            response = client.head("https://api.github.com/")
        if response.status_code == 407:
            raise HTTPException(502, "Прокси отклонил авторизацию (HTTP 407)")
        if not response.is_success:
            raise HTTPException(502, f"GitHub через прокси вернул HTTP {response.status_code}")
    except httpx.ProxyError as exc:
        raise HTTPException(502, proxy_error_message(exc)) from None
    except httpx.HTTPError:
        raise HTTPException(502, "Не удалось соединиться с GitHub через прокси. Проверьте адрес, TLS и доступ к сети") from None
    return {"ok": True}
