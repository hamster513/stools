"""Local setup CLI and an HTTPS admin UI served only over a private Unix socket."""

import argparse
import getpass
import os
import secrets
import socket
import sqlite3
import stat
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qsl

import uvicorn
from fastapi import FastAPI, Request
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse, Response

from .access import tls_options
from .admin_store import RECENT_LOGIN, AdminStore, Conflict, LoginThrottled

HOST = "127.0.0.1:9443"
COOKIE = "__Host-stools-admin"
IDLE = 15 * 60
LIFETIME = 8 * 3600
MAX_SESSIONS = 128
MAX_FORM = 4096
TEMPLATE = Environment(
    loader=FileSystemLoader(Path(__file__).with_name("admin_templates")),
    autoescape=True,
    undefined=StrictUndefined,
).get_template("keys.html")


def utc_label(value: int) -> str:
    return datetime.fromtimestamp(value, UTC).strftime("%d.%m.%Y %H:%M:%S")


@dataclass
class Session:
    generation: int
    created: float
    touched: float
    logged_in: bool = False
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    pending: str = ""


class Panel:
    def __init__(self, store: AdminStore):
        self.store = store
        self.sessions: dict[str, Session] = {}
        self.lock = threading.Lock()

    def start(self, previous, generation, now, logged_in=False):
        self.sessions.pop(previous, None)
        if len(self.sessions) >= MAX_SESSIONS:
            del self.sessions[min(self.sessions, key=lambda sid: self.sessions[sid].touched)]
        sid = secrets.token_urlsafe(32)
        session = self.sessions[sid] = Session(generation, now, now, logged_in)
        return sid, session

    def serve(self, path: bytes, sid: str, form: dict | None) -> Response:
        with self.lock:
            try:
                return self._serve(path, sid, form)
            except (OSError, sqlite3.Error):
                return Response(status_code=503)

    def _serve(self, path, sid, form):
        actual, generation = self.store.identity()
        if not secrets.compare_digest(path, f"/{actual}".encode()):
            return Response(status_code=404)
        now = time.monotonic()
        for key, old in list(self.sessions.items()):
            if (
                old.generation != generation
                or now - old.touched >= IDLE
                or now - old.created >= LIFETIME
            ):
                del self.sessions[key]
        session = self.sessions.get(sid)
        secret, message, status = None, "", 200
        if form is None:
            if not session:
                sid, session = self.start(sid, generation, now)
            session.pending = ""
        else:
            if (
                not form
                or not session
                or not secrets.compare_digest(form.get("csrf", "").encode(), session.csrf.encode())
            ):
                return Response(status_code=403)
            session.csrf = secrets.token_urlsafe(32)
            action = form.get("action")
            if action == "login" and not session.logged_in:
                try:
                    valid = self.store.login(
                        generation, form.get("login", ""), form.get("password", "")
                    )
                except LoginThrottled:
                    valid, status = False, 429
                if valid:
                    sid, session = self.start(sid, generation, now, logged_in=True)
                else:
                    status = 401 if status != 429 else status
                    message = "Войти не удалось. Проверьте данные или повторите попытку позже."
            elif not session.logged_in:
                return Response(status_code=403)
            elif action == "logout":
                del self.sessions[sid]
                self.store.audit("logout")
                response = Response(status_code=303, headers={"Location": f"/{actual}"})
                response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
                return response
            elif now - session.created >= RECENT_LOGIN:
                sid, session = self.start(sid, generation, now)
                message = "Для изменения ключей войдите ещё раз. Операция не выполнена."
            else:
                pending, session.pending = session.pending, ""
                key_id = form.get("key_id", "")
                try:
                    if action == "confirm":
                        session.pending = key_id
                    elif action == "revoke":
                        if not pending or pending != key_id or form.get("confirm") != key_id:
                            return Response(status_code=403)
                        self.store.change_key(generation, "revoke", key_id=key_id)
                        message = f"Ключ {key_id} отозван."
                    elif action in {"issue", "rotate"}:
                        expires = datetime.strptime(
                            form.get("expires", ""), "%Y-%m-%dT%H:%M"
                        ).replace(tzinfo=UTC)
                        secret = self.store.change_key(
                            generation,
                            action,
                            name=form.get("name", ""),
                            key_id=key_id if action == "rotate" else "",
                            expires_at=int(expires.timestamp()),
                        )
                    else:
                        return Response(status_code=400)
                except Conflict:
                    self.store.audit("conflict")
                    status, message = 409, "Состояние ключа изменилось. Обновите страницу."
                except (ValueError, OverflowError):
                    self.store.audit("invalid_input")
                    status, message = (
                        400,
                        "Проверьте название системы и укажите будущую дату в UTC.",
                    )
        session.touched = now
        rows = self.store.list_keys() if session.logged_in else []
        confirm = next((row for row in rows if row["key_id"] == session.pending), None)
        nonce = secrets.token_urlsafe(24)
        html = TEMPLATE.render(
            csrf=session.csrf,
            logged_in=session.logged_in,
            keys=rows,
            confirm=confirm,
            secret=secret,
            message=message,
            nonce=nonce,
            utc_label=utc_label,
            default_expiry=(datetime.now(UTC) + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M"),
        )
        response = HTMLResponse(html, status_code=status)
        response.headers["Content-Security-Policy"] = (
            f"default-src 'none'; style-src 'nonce-{nonce}'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        if status == 429:
            response.headers["Retry-After"] = "300"
        response.set_cookie(COOKIE, sid, secure=True, httponly=True, samesite="strict")
        return response


async def parse_form(request: Request) -> dict | None:
    origin = request.headers.getlist("origin")
    # With no-referrer, browser navigations can send an opaque Origin.
    same_site = request.headers.getlist("sec-fetch-site") == ["same-origin"]
    if origin != [f"https://{HOST}"] and not (same_site and origin == ["null"]):
        return None
    if request.headers.get("content-type", "").split(";")[0] != "application/x-www-form-urlencoded":
        return None
    body = bytearray()
    async for part in request.stream():
        if len(body) + len(part) > MAX_FORM:
            return None
        body.extend(part)
    try:
        pairs = parse_qsl(
            body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=8
        )
    except ValueError:
        return None
    values = dict(pairs)
    return values if len(values) == len(pairs) else None


def create_app(store: AdminStore) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    panel = Panel(store)

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def index(request: Request):
        if (
            request.scope["scheme"] != "https"
            or request.headers.getlist("host") != [HOST]
            or request.scope["query_string"]
        ):
            return Response(status_code=404)
        form = None
        if request.method == "POST":
            form = await parse_form(request) or {}
        response = await run_in_threadpool(
            panel.serve, request.scope["raw_path"], request.cookies.get(COOKIE, ""), form
        )
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            }
        )
        return response

    return app


def bind_private_socket(path: Path) -> socket.socket:
    # Pre-bind instead of letting the HTTP server choose socket permissions.
    parent = path.parent.stat()
    if parent.st_mode & 0o022 or parent.st_uid != os.getuid():
        raise PermissionError(
            "Каталог сокета должен принадлежать администратору и быть защищён от записи."
        )
    if path.exists():
        if not stat.S_ISSOCK(path.lstat().st_mode):
            raise FileExistsError("Путь сокета занят.")
        with socket.socket(socket.AF_UNIX) as probe:
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                raise FileExistsError("Админка уже запущена.")
    listener = socket.socket(socket.AF_UNIX)
    try:
        listener.bind(str(path))
        path.chmod(0o600)
        return listener
    except BaseException:
        listener.close()
        raise


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Управление ключами обновлений STools")
    parser.add_argument(
        "command",
        nargs="?",
        choices=("init", "reset-admin", "change-path", "show-path", "revoke-all"),
    )
    command = parser.parse_args().command
    store = AdminStore.from_env()
    if not command:
        store.identity()
        config = uvicorn.Config(create_app(store), limit_concurrency=16, **tls_options())
        path = Path(os.environ["STOOLS_ADMIN_SOCKET"])
        with bind_private_socket(path) as listener:
            try:
                uvicorn.Server(config).run(sockets=[listener])
            finally:
                path.unlink(missing_ok=True)
        return
    if command == "revoke-all":
        store.revoke_all()
        return
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit("Требуется интерактивный терминал.")
    if command in {"init", "reset-admin"}:
        login = input("Логин администратора: ")
        password = getpass.getpass("Пароль (14–256 символов): ")
        if password != getpass.getpass("Повторите пароль: "):
            raise SystemExit("Пароли не совпадают.")
        if command == "init":
            path = store.init(login, password)
        else:
            store.reset_admin(login, password)
            return
    elif command == "change-path":
        path = store.change_path()
    else:
        path, _ = store.identity()
    print(f"https://{HOST}/{path}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, sqlite3.Error, OSError) as exc:
        raise SystemExit(f"Операция не выполнена. {exc}") from None
