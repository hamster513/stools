"""Журнал действий.

Пишется после ответа, из ASGI-middleware: зависимость не знает код
ответа, а он и есть главное — прошло действие или нет. Пользователь
берётся из `request.state.user`, который кладёт api/rbac.require_access;
для неудачного входа `auth.login` кладёт `request.state.audit_login`.
Тело запроса не читается никогда.
"""
from __future__ import annotations

import datetime as dt
import logging
import re
import time
from typing import Any
from typing import cast as typing_cast

from sqlalchemy import delete
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from api.db.base import get_sessionmaker
from api.db.models import AppUser, AuditEvent
from api.routers.irp_context import PATHS as IRP_CONTEXT_PATHS

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
#: Вход через провайдера: строка запроса этих ручек в журнал не попадает.
OIDC_PREFIX = "/api/auth/oidc/"
SESSION_PATHS = frozenset({
    "/api/auth/login",
    "/api/auth/logout",
    OIDC_PREFIX + "start",
    OIDC_PREFIX + "callback",
})
MAX_SUMMARY = 200
#: Чтение, которое уносит данные из системы, пишется как действие (аудит L5):
#: выгрузки и просмотр содержимого политик. Выгрузки списков — одним шаблоном `…/export`
#: (api/platform/export.py); старые пути `export.csv` — пока живы.
RECORDED_READS = (
    re.compile(r"/api/radar/nginx/snapshots/[0-9]+/original$"),
    re.compile(r"/api/settings/audit/export\.csv$"),
    re.compile(r"/api/.+/export$"),
    re.compile(r"/api/ksc/snapshots/[^/]+/policies/[^/]+/contents$"),
    re.compile(r"/api/toolbox/scrub/jobs/[^/]+/(result|report|mapping)$"),
    re.compile(r"/api/toolbox/aliases/export\.csv$"),
)

logger = logging.getLogger(__name__)


def changes_summary(fields: list[str]) -> str:
    """Сводка правки настроек: имена изменённых полей, без значений."""
    return "изменено: " + ", ".join(fields) if fields else "без изменений"


def _groups_label(db: Session, user: AppUser | None) -> str | None:
    """Группы пользователя через запятую — что у него было на момент действия."""
    if user is None:
        return None
    # Лениво: пакет api.platform тянет роутеры модулей, а они импортируют этот модуль.
    from api.platform.services.access import groups_of

    return ", ".join(g.name for g in groups_of(db, user.id)) or None


def record(
    db: Session,
    *,
    user: AppUser | None,
    login: str,
    method: str,
    path: str,
    status: int,
    ip: str | None,
    summary: str | None,
) -> None:
    db.add(
        AuditEvent(
            user_id=user.id if user else None,
            login=login,
            role=_groups_label(db, user),
            method=method,
            path=path,
            status=status,
            ip=ip,
            summary=summary,
        )
    )
    db.commit()


def purge_old(db: Session, days: int) -> int:
    cutoff = dt.datetime.now(dt.UTC) - dt.timedelta(days=days)
    result = typing_cast(CursorResult[Any], db.execute(delete(AuditEvent).where(AuditEvent.at < cutoff)))
    db.commit()
    return int(result.rowcount or 0)


def _should_record(method: str, path: str, status: int, summary: str) -> bool:
    if not path.startswith("/api/"):
        return False
    #: Удавшийся /start — не действие, а всего лишь редирект к провайдеру:
    #: он случается на каждое нажатие кнопки входа и на каждый возврат по
    #: «назад», и в журнале от него один шум. Отказ там тоже 302, но у него
    #: обработчик оставил сводку с кодом — по ней они и различаются.
    if path == OIDC_PREFIX + "start" and status == 302 and not summary:
        return False
    if status == 403:
        return True
    if method == "GET" and any(pattern.match(path) for pattern in RECORDED_READS):
        return True
    return method in WRITE_METHODS or path in SESSION_PATHS


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        started = time.monotonic()
        response = await call_next(request)
        path = request.url.path
        context = path in IRP_CONTEXT_PATHS
        if not context and response.status_code == 413 and not hasattr(request.state, "user"):
            return response  # Preserve the previous treatment of early anonymous upload refusals.
        #: Обработчик может сам сказать, что писать в сводку. У ручек входа
        #: через провайдера строка запроса не годится в неё никогда: там код
        #: авторизации и state, а до обработчика дело доходит не всегда.
        #: Сводка нужна до отбора: по ней /start отличает отказ от успеха.
        own_summary = getattr(request.state, "audit_summary", None)
        if context:
            elapsed = int((time.monotonic() - started) * 1000)
            result = getattr(request.state, "irp_result", "ok") if response.status_code == 200 else "refused"
            summary = f"result={result} elapsed_ms={elapsed}"
            request.state.audit_anonymous = True
            request.state.audit_login = "TheWASP" if hasattr(request.state, "irp_context_settings") else "—"
        elif own_summary is not None:
            summary = str(own_summary)
        elif path.startswith((OIDC_PREFIX, "/api/settings/thewasp")):
            summary = ""
        else:
            summary = request.url.query
        if not _should_record(request.method, path, response.status_code, summary):
            return response
        user: AppUser | None = None if context else getattr(request.state, "user", None)
        #: Без пользователя пишутся только вход и выход и отказ по источнику
        #: запроса (api/origin.py): анонимные 422 и 404 — не действия, а шум (L1).
        if user is None and path not in SESSION_PATHS and not getattr(request.state, "audit_anonymous", False):
            return response
        login = user.login if user else str(getattr(request.state, "audit_login", "") or "")
        if not login and response.status_code == 401:
            return response  # анонимный запрос без сессии — не действие
        try:
            with get_sessionmaker()() as db:
                record(
                    db,
                    user=user,
                    #: Колонка String(255): Postgres иначе отвергнет
                    #: вставку, и попытка входа с длинным логином
                    #: исчезнет из журнала целиком.
                    login=(login or "—")[:255],
                    method=request.method,
                    path=path,
                    status=response.status_code,
                    ip=request.client.host if request.client and not context else None,
                    summary=summary[:MAX_SUMMARY] or None,
                )
        except Exception:
            #: Уже готовый ответ клиенту важнее сбоя записи в журнал —
            #: обрыв соединения с базой не должен превращать успешный
            #: запрос в 500.
            logger.exception("не удалось записать событие в журнал действий")
        return response
