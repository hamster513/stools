"""Pull only signed, versioned data from the configured update server."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import ssl
import tempfile
from pathlib import Path
from typing import Any, Self

import httpx
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from sqlalchemy import text
from sqlalchemy.orm import Session

from api.crypto import SecretUnreadable, decrypt
from api.db.models import AppSetting
from api.outbound_proxy import load_proxy
from api.platform.secret_fields import put_setting
from kbaudit.outbound_http import client_options

from .remote_settings import (
    APPLIED,
    INTEL,
    RemoteSettings,
    load_remote_settings,
    save_applied,
    sequence_key,
)

DATASETS = frozenset(("nvd", "ghsa", "epss", "kev", "exploitdb", "msf", "attack", "trivy", "oval",
                      "os-lifecycle", "mitre", "trends", *INTEL))
MAX_CATALOG = 4 * 1024**2
MAX_PACKAGE = 2 * 1024**3
INVALID = "Сервер вернул некорректный каталог обновлений."
NETWORK_ERROR = "Нет связи с сервером обновлений. Проверьте адрес, сертификат и настройки прокси."


def _time(value: str) -> dt.datetime:
    date = dt.datetime.fromisoformat(value)
    if date.tzinfo is None:
        raise ValueError(INVALID)
    return date


def verify_catalog(raw: bytes, public_key: str) -> dict[str, Any]:
    try:
        envelope = json.loads(raw)
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
        key = load_pem_public_key(public_key.encode())
        if not isinstance(key, Ed25519PublicKey):
            raise TypeError
        key.verify(signature, payload)
    except (ValueError, KeyError, TypeError, RecursionError, InvalidSignature, UnsupportedAlgorithm):
        raise ValueError("Подпись каталога не прошла проверку. Проверьте открытый ключ сервера.") from None
    now = dt.datetime.now(dt.UTC)
    try:
        catalog = json.loads(payload)
        if (catalog["version"] != 1 or type(catalog["sequence"]) is not int or catalog["sequence"] < 1
                or not isinstance(catalog["datasets"], dict) or not isinstance(catalog.get("status", {}), dict)):
            raise ValueError
        created, expires = _time(catalog["created_at"]), _time(catalog["expires_at"])
        for name, state in catalog.get("status", {}).items():
            if name not in DATASETS or not isinstance(state, dict) or state.get("state") not in ("ok", "partial", "error"):
                raise ValueError
        for name, entries in catalog["datasets"].items():
            if name not in DATASETS or not isinstance(entries, list) or len(entries) > 4096:
                raise ValueError
            for entry in entries:
                if (not re.fullmatch("[0-9a-f]{64}", entry["sha256"])
                        or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._-]{0,199}", entry["filename"])
                        or type(entry["size"]) is not int or not 0 < entry["size"] <= MAX_PACKAGE
                        or entry["mode"] not in ("full", "updates")
                        or _time(entry["created_at"]) > now + dt.timedelta(minutes=5)):
                    raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise ValueError(INVALID) from None
    if not created <= now + dt.timedelta(minutes=5) or expires <= max(now, created):
        raise ValueError("Срок действия каталога истёк или часы сервера не синхронизированы.")
    return catalog


def _check(response: httpx.Response) -> None:
    if response.status_code in (401, 403):
        raise ValueError("Ключ не принят. Проверьте срок действия и отзыв ключа у администратора.")
    if response.status_code == 429:
        raise ValueError("Сервер ограничил частоту запросов. Повторите позже.")
    if response.status_code not in (200, 206):
        raise ValueError(f"Сервер обновлений вернул HTTP {response.status_code}.")
    if response.headers.get("content-encoding", "identity") != "identity":
        raise ValueError("Неожиданное кодирование ответа.")


class RemoteClient:
    def __init__(self, db: Session, settings: RemoteSettings | None = None, *, remember: bool = False):
        self.db = db
        self.preview = settings is not None and not remember
        self.settings = settings or load_remote_settings(db)
        self.directory: tempfile.TemporaryDirectory[str] | None = None
        self.key_expires_at: str | None = None

    def __enter__(self) -> Self:
        cfg = self.settings
        if cfg.mode != "server" or not cfg.token.startswith("enc:"):
            raise ValueError("Настройте подключение к серверу обновлений.")
        # Do not let every due schedule retry a rejected key. A replacement has a new
        # encrypted value and can be verified immediately. Explicit probes bypass the pause.
        self.pause_key = "updates.pause." + hashlib.sha256(cfg.token.encode()).hexdigest()[:32]
        if not self.preview:
            pause = self.db.get(AppSetting, self.pause_key, populate_existing=True)
            if pause and _time(json.loads(pause.value_json)) > dt.datetime.now(dt.UTC):
                raise ValueError("Ключ не принят. Автоматические запросы приостановлены на 15 минут. Проверьте ключ.")
        proxy = load_proxy(self.db).url_for("updates") if cfg.use_proxy else None
        if cfg.use_proxy and not proxy:
            raise ValueError("Включите прокси для обновлений в общих настройках.")
        options = client_options(proxy, trust_env=False)
        try:
            if cfg.ca_pem:
                options["verify"] = ssl.create_default_context(cadata=cfg.ca_pem)
            token = decrypt(cfg.token)
        except (SecretUnreadable, ValueError, ssl.SSLError):
            raise ValueError("Не удалось прочитать сертификат CA или ключ доступа.") from None
        self.http = httpx.Client(base_url=cfg.url, timeout=httpx.Timeout(90, connect=10),
                                 headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"},
                                 follow_redirects=False, **options)
        try:
            with self.http.stream("GET", "/v1/catalog") as response:
                self._check_response(response)
                self.key_expires_at = response.headers.get("X-Key-Expires-At")
                raw = bytearray()
                for chunk in response.iter_bytes(65536):
                    raw.extend(chunk)
                    if len(raw) > MAX_CATALOG:
                        raise ValueError(INVALID)
            self.catalog = verify_catalog(bytes(raw), cfg.public_key)
            self._check_sequence(hashlib.sha256(raw).hexdigest())
            return self
        except httpx.HTTPError:
            self.http.close()
            raise ValueError(NETWORK_ERROR) from None
        except Exception:
            self.http.close()
            raise

    def _check_response(self, response: httpx.Response) -> None:
        if response.status_code in (401, 403) and not self.preview:
            until = dt.datetime.now(dt.UTC) + dt.timedelta(minutes=15)
            with Session(bind=self.db.get_bind()) as session:
                session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": self.pause_key})
                put_setting(session, self.pause_key, json.dumps(until.isoformat()), None)
        _check(response)

    def _check_sequence(self, digest: str) -> None:
        # Remember the highest observed generation even when a client restarts.
        key = sequence_key(self.settings)
        sequence = self.catalog["sequence"]
        with Session(bind=self.db.get_bind()) as session:
            session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": key})
            row = session.get(AppSetting, key)
            if row:
                old = json.loads(row.value_json)
                if old["sequence"] > sequence or (old["sequence"] == sequence and old["digest"] != digest):
                    raise ValueError("Каталог старее ранее полученного или имеет конфликтующую версию.")
                if old["sequence"] == sequence and old.get("info") == self.summary():
                    return
            if not self.preview:
                cache = {"sequence": sequence, "digest": digest, "info": self.summary()}
                put_setting(session, key, json.dumps(cache), None)

    def summary(self) -> dict[str, Any]:
        result = {}
        datasets = self.catalog["datasets"]
        states = self.catalog.get("status", {})
        for name in sorted(set(datasets) | set(states)):
            items = datasets.get(name, [])
            newest = items[-1] if items else {}
            result[name] = {k: newest.get(k) for k in ("created_at", "sha256", "size")}
            result[name]["state"] = states.get(name, {}).get("state", "ok" if items else "error")
        return {"version": self.catalog["version"], "sequence": self.catalog["sequence"],
                "created_at": self.catalog["created_at"], "key_expires_at": self.key_expires_at,
                "datasets": result}

    def __exit__(self, *exc: object) -> None:
        self.http.close()
        if self.directory:
            self.directory.cleanup()

    def entries(self, name: str) -> list[dict]:
        entries = self.catalog["datasets"].get(name)
        if not entries:
            raise ValueError(f"Для {name} ещё нет опубликованного пакета. Проверьте состояние источника.")
        return list(entries)

    def is_applied(self, name: str, entry: dict, **context: Any) -> bool:
        row = self.db.get(AppSetting, APPLIED + name, populate_existing=True)
        if not row:
            return False
        saved = json.loads(row.value_json)
        return saved["sha256"] == entry["sha256"] and all(saved.get(k) == v for k, v in context.items())

    def mark_applied(self, name: str, entry: dict, **context: Any) -> None:
        if entry not in self.entries(name):
            raise ValueError(INVALID)
        save_applied(self.db, name, entry, **context)

    def download(self, entry: dict) -> Path:
        if not any(entry in entries for entries in self.catalog["datasets"].values()):
            raise ValueError(INVALID)
        if self.directory is None:
            self.directory = tempfile.TemporaryDirectory(prefix="stools-mirror-")
        target = Path(tempfile.mkdtemp(dir=self.directory.name)) / entry["filename"]
        size, checksum = entry["size"], entry["sha256"]
        written = 0
        digest = hashlib.sha256()
        for attempt in range(3):
            if not self.preview and load_remote_settings(self.db) != self.settings:
                raise ValueError("Настройки изменились. Запустите обновление заново.")
            headers = {"Range": f"bytes={written}-"} if written else {}
            try:
                with self.http.stream("GET", f"/v1/packages/{checksum}", headers=headers) as response:
                    self._check_response(response)
                    if response.status_code == 206:
                        if not written or response.headers.get("Content-Range") != f"bytes {written}-{size-1}/{size}":
                            raise ValueError("Сервер вернул неверный диапазон пакета.")
                    else:
                        written, digest = 0, hashlib.sha256()
                    with target.open("ab" if written else "wb") as stream:
                        for chunk in response.iter_bytes(256 * 1024):
                            written += len(chunk)
                            if written > size:
                                raise ValueError("Размер пакета превышает подписанное значение.")
                            digest.update(chunk)
                            stream.write(chunk)
                if written == size:
                    if digest.hexdigest() != checksum:
                        raise ValueError("Нарушена целостность пакета обновлений.")
                    return target
            except httpx.TransportError:
                if attempt == 2:
                    raise ValueError(NETWORK_ERROR) from None
        raise ValueError("Скачан неполный пакет обновлений. Повторите синхронизацию.")
