"""Choose the display dataset independently of authentication and live workers."""
import json
import re
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import date
from functools import lru_cache
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, Engine
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from api.db.base import get_db
from api.db.models import AppSetting

ACTIVE_KEY = "diagnostics.radar.active"
PACKAGE_ID = re.compile(r"[0-9a-f]{32}")
READ_ONLY = "Диагностический срез Радара доступен только для чтения."
CHANGED = "Набор данных Радара сменился. Откройте текущий Радар и повторите поиск."


class RadarReadOnly(HTTPException):
    def __init__(self) -> None:
        super().__init__(409, READ_ONLY)


@lru_cache(maxsize=4)
def _display_engine(url: URL) -> Engine:
    # Authentication can already occupy every slot in the application's pool.
    # Short-lived display connections must not wait for one of those same slots.
    return create_engine(url, poolclass=NullPool)


def active_package(db: Session) -> str | None:
    # This session belongs to the application. Never resolve the pointer inside a package.
    if db.get_bind().dialect.name == "postgresql":
        raw = db.scalar(text("SELECT value_json FROM public.app_setting WHERE key = :key LIMIT 1"), {"key": ACTIVE_KEY})
    else:
        raw = db.scalar(select(AppSetting.value_json).where(AppSetting.key == ACTIVE_KEY))
    if raw is None:
        return None
    try:
        pointer = json.loads(raw)
        if isinstance(pointer, dict) and set(pointer) == {"package_id", "previous"} and all(
            value is None or isinstance(value, str) and PACKAGE_ID.fullmatch(value) for value in pointer.values()
        ):
            package_id = pointer["package_id"]
            return package_id if isinstance(package_id, str) else None
    except (TypeError, ValueError):
        pass
    raise HTTPException(503, "Повреждён указатель активного среза Радара.")


@contextmanager
def package_session(live: Session, package_id: str) -> Iterator[Session]:
    if not PACKAGE_ID.fullmatch(package_id) or live.get_bind().dialect.name != "postgresql":
        raise HTTPException(503, "Не поддерживается хранилище диагностического среза.")
    schema = "stools_radar_" + package_id
    # A separate connection and identity map keep session refresh, audit and RBAC on the stand.
    # The outer transaction owns SET LOCAL through the entire read, even if an inner
    # Session is closed. Closing this connection also discards its namespace.
    with _display_engine(live.get_bind().engine.url).begin() as conn:
        conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        present = conn.scalar(text("""
            SELECT pg_catalog.has_schema_privilege(n.oid, 'USAGE')
            FROM pg_catalog.pg_namespace n WHERE n.nspname = :schema LIMIT 1
        """), {"schema": schema})
        if not present:
            raise HTTPException(503, "Схема активного среза Радара недоступна.")
        # A backend reused from another request can have temporary relations. Never
        # allow an identically named temporary table to satisfy a missing package table.
        if conn.scalar(text("SELECT EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace = pg_catalog.pg_my_temp_schema())")):
            raise HTTPException(503, "Соединение с временными таблицами непригодно для чтения среза.")
        conn.execute(text("SELECT pg_catalog.set_config('search_path', :path, true)"),
                     {"path": f"pg_catalog,{schema},pg_temp"})
        try:
            as_of = conn.scalar(text("SELECT as_of FROM _bundle_meta LIMIT 1"))
        except ProgrammingError as exc:
            raise HTTPException(503, "Метаданные диагностического среза недоступны.") from exc
        if type(as_of) is not date:
            raise HTTPException(503, "Отсутствует дата расчёта риска в диагностическом срезе.")
        with Session(bind=conn, autoflush=False, info={"radar_package": package_id, "radar_as_of": as_of}) as reader:
            yield reader


def radar_db(request: Request, live: Annotated[Session, Depends(get_db)]) -> Iterator[Session]:
    write = request.method not in {"GET", "HEAD"}
    with ExitStack() as stack:
        if write and live.get_bind().dialect.name == "postgresql":
            # A connection test may commit before contacting the integration. Pin the
            # live generation on a separate transaction until the handler finishes.
            from api.platform.sync_queue.worker import DISPATCH_LOCK

            guard = stack.enter_context(_display_engine(live.get_bind().engine.url).begin())
            guard.execute(text("SELECT pg_catalog.pg_advisory_xact_lock_shared(:key)"), {"key": DISPATCH_LOCK})
        package_id = active_package(live)
        expected = request.query_params.get("radar_package")
        if expected is not None and expected != (package_id or "live"):
            raise HTTPException(409, CHANGED)
        if package_id is None:
            yield live
            return
        if write:
            raise RadarReadOnly()
        if request.url.path.endswith("/original"):
            raise HTTPException(404, "Оригиналы конфигураций в срез не входят.")
        yield stack.enter_context(package_session(live, package_id))
