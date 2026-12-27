"""Administrator-managed egress for external integrations."""
import ssl

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.outbound_proxy import ProxyUpdate, ProxyView, load_proxy, prepare_proxy, save_proxy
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
def test_proxy(payload: ProxyUpdate | None = None, db: Session = Depends(get_db)) -> dict[str, bool | str]:
    from api.modules.vm.services.remote_settings import load_remote_settings

    settings = load_remote_settings(db)
    if settings.mode == "files":
        raise HTTPException(400, "В режиме «Только файлы» сетевые проверки отключены")
    try:
        saved = load_proxy(db)
        proxy = (prepare_proxy(payload, saved) if payload is not None else saved).url_for()
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    if proxy is None:
        raise HTTPException(422, "Включите прокси перед проверкой")

    server = settings.mode == "server"
    target = "Сервер обновлений" if server else "GitHub"
    url = f"{settings.url}/v1/catalog" if server else "https://api.github.com/"
    if server and not settings.url.startswith("https://"):
        raise HTTPException(422, "Проверьте адрес сервера обновлений")
    try:
        options = client_options(proxy, trust_env=False)
        if server and settings.ca_pem:
            options["verify"] = ssl.create_default_context(cadata=settings.ca_pem)
        # Test only the route. Never send the STools key through an uncommitted proxy.
        with httpx.Client(**options, timeout=10, follow_redirects=False) as client:
            response = client.head(url)
        if response.status_code == 407:
            raise HTTPException(502, "Прокси отклонил авторизацию (HTTP 407)")
        challenge = (server and response.status_code == 401
                     and response.headers.get("www-authenticate", "").lower().split()[:1] == ["bearer"])
        if not response.is_success and not challenge:
            raise HTTPException(502, f"{target} через прокси вернул HTTP {response.status_code}")
    except httpx.ProxyError as exc:
        raise HTTPException(502, proxy_error_message(exc)) from None
    except httpx.TimeoutException:
        raise HTTPException(502, "Истекло время ожидания ответа. Проверьте сервер и порт прокси") from None
    except (httpx.HTTPError, OSError, ValueError):
        raise HTTPException(502, f"{target} недоступен через прокси. Проверьте сервер, порт и сертификаты TLS") from None
    return {"ok": True, "target": "server" if server else "github"}
