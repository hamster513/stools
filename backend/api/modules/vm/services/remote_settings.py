"""Private connection details shared by all STools external data jobs."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.crypto import encrypt
from api.db.models import AppSetting
from api.settings import get_settings

KEY = "updates.connection"
APPLIED = "updates.applied."
INTEL = ("news", "sigma", "elastic")
FILES_ONLY = "Выбран режим «Только файлы». Импортируйте архив в настройках VM."


class RemoteSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["direct", "server", "files"] = "direct"
    url: str = Field(default="", max_length=512)
    ca_pem: str = Field(default="", max_length=65536)
    public_key: str = Field(default="", max_length=512)
    token: str = Field(default="", max_length=2048, repr=False)
    use_proxy: bool = False

    def view(self) -> dict:
        return {**self.model_dump(exclude={"token"}), "token_set": bool(self.token)}


def load_remote_settings(db: Session) -> RemoteSettings:
    row = db.get(AppSetting, KEY, populate_existing=True)
    return RemoteSettings.model_validate_json(row.value_json) if row else RemoteSettings()


def applied_data(db: Session) -> dict:
    rows = db.scalars(select(AppSetting).where(AppSetting.key.startswith(APPLIED)).limit(32))
    return {row.key[len(APPLIED):]: json.loads(row.value_json) for row in rows}


def save_applied(db: Session, name: str, entry: dict, **context: str) -> None:
    from api.platform.secret_fields import put_setting

    progress = {**context, "sha256": entry["sha256"], "size": entry["size"], "created_at": entry["created_at"],
                "applied_at": dt.datetime.now(dt.UTC).isoformat()}
    put_setting(db, APPLIED + name, json.dumps(progress), None)


def sequence_key(config: RemoteSettings) -> str:
    return "updates.seq." + hashlib.sha256(config.url.encode()).hexdigest()[:32]


def cached_catalog(db: Session, config: RemoteSettings) -> dict | None:
    if config.mode != "server":
        return None
    row = db.get(AppSetting, sequence_key(config))
    return json.loads(row.value_json).get("info") if row else None


def task_versions(db: Session) -> dict[str, dict]:
    info = cached_catalog(db, load_remote_settings(db))
    if not info:
        return {}
    local = applied_data(db)
    names = {"mitre": "attack/download/0", "trends": "vm/trends_pull/0"}
    return {
        names.get(name, f"vm/ref_{name}/0"): {
            "local": local.get(name, {}).get("created_at"),
            "applied_at": local.get(name, {}).get("applied_at"),
            "available": item.get("created_at"), "size": item.get("size"),
            "state": item["state"], "catalog_at": info["created_at"],
        } for name, item in info["datasets"].items()
    }


def merged(db: Session, value: RemoteSettings) -> RemoteSettings:
    old = load_remote_settings(db)
    if value.mode != "server":
        return old.model_copy(update={"mode": value.mode})
    url = value.url.strip().rstrip("/")
    try:
        parts = urlsplit(url)
        valid = (parts.scheme == "https" and parts.hostname and not parts.path
                 and not parts.query and not parts.fragment and parts.username is None
                 and parts.password is None and (parts.port is None or 1 <= parts.port <= 65535)
                 and re.fullmatch(r"https://[A-Za-z0-9.\[\]:_-]+", url))
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Укажите HTTPS-адрес сервера без пути и параметров.")
    if not get_settings().session_secret:
        raise ValueError("Для ключа доступа необходимо настроить шифрование STools (STOOLS_SESSION_SECRET).")
    ca = value.ca_pem.strip()
    if ca and not re.fullmatch(r"(?:-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*)+", ca):
        raise ValueError("Нужен открытый сертификат CA в формате PEM.")
    if not re.fullmatch(r"-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----", value.public_key.strip()):
        raise ValueError("Нужен открытый ключ подписи Ed25519 в формате PEM.")
    if value.token:
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value.token):
            raise ValueError("Неверный формат ключа доступа.")
        token = encrypt(value.token)
    else:
        if (url, ca) != (old.url, old.ca_pem):
            raise ValueError("Для нового адреса или CA введите ключ доступа заново.")
        token = old.token
    if not token.startswith("enc:"):
        raise ValueError("Введите индивидуальный ключ доступа.")
    return value.model_copy(update={"token": token, "url": url, "ca_pem": ca,
                                    "public_key": value.public_key.strip()})
