"""Explicit per-integration egress. The process environment is never modified."""
from __future__ import annotations

import datetime as dt
import json
from typing import Literal
from urllib.parse import quote, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy import text
from sqlalchemy.orm import Session

from api.crypto import decrypt, encrypt
from api.db.models import AppSetting
from api.settings import get_settings

KEY = "outbound.proxy.connection"
Scope = Literal["updates", "scanfactory", "llm"]


class ProxyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    enabled: bool = False
    address: str = Field(default="", max_length=1024)
    auth: Literal["none", "basic"] = "none"
    username: str = Field(default="", max_length=256)
    updates: bool = True
    scanfactory: bool = True
    llm: bool = True

    @field_validator("address")
    @classmethod
    def origin(cls, value: str) -> str:
        if not value:
            return ""
        try:
            u = urlsplit(value)
            if (u.scheme in ("http", "https") and u.hostname and u.username is None and u.password is None
                    and u.path in ("", "/") and not any(c in value for c in "?#\\%")
                    and not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)
                    and (u.port is None or 1 <= u.port <= 65535)):
                return str(httpx.URL(value)).rstrip("/")
        except (ValueError, httpx.InvalidURL):
            pass
        raise ValueError("Укажите адрес HTTP(S)-прокси без пути и учётных данных")

    @field_validator("username")
    @classmethod
    def basic_username(cls, value: str) -> str:
        if ":" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Логин HTTP Basic содержит недопустимые символы")
        return value


class ProxyUpdate(ProxyConfig):
    password: SecretStr | None = Field(default=None, max_length=4096, repr=False)


class ProxyView(ProxyConfig):
    has_password: bool


class StoredProxy(ProxyConfig):
    # This JSON key is also recognized by the backup anonymizer.
    password: SecretStr = Field(default=SecretStr(""), exclude=True, repr=False)

    def view(self) -> ProxyView:
        return ProxyView(**self.model_dump(), has_password=bool(self.password.get_secret_value()))

    def url_for(self, scope: Scope | None = None) -> SecretStr | None:
        if not self.enabled or (scope is not None and not getattr(self, scope)):
            return None
        if not self.address:
            raise ValueError("В настройках отсутствует адрес прокси")
        if self.auth == "none":
            return SecretStr(self.address)
        password = decrypt(self.password.get_secret_value())
        if not password or not self.username:
            raise ValueError("Сохраните логин и пароль прокси заново")
        parsed = urlsplit(self.address)
        auth = quote(self.username, safe="") + ":" + quote(password, safe="")
        return SecretStr(f"{parsed.scheme}://{auth}@{parsed.netloc}")


def load_proxy(db: Session) -> StoredProxy:
    row = db.get(AppSetting, KEY, populate_existing=True)
    return StoredProxy.model_validate_json(row.value_json) if row else StoredProxy()


def prepare_proxy(form: ProxyUpdate, previous: StoredProxy) -> StoredProxy:
    """Validate a draft without persisting it or moving credentials to a different proxy."""
    config = form.model_dump(exclude={"password"})
    sealed = previous.password.get_secret_value()
    if form.enabled and not form.address:
        raise ValueError("Укажите адрес прокси")
    if form.auth == "basic":
        if not form.username or not form.address:
            raise ValueError("Для HTTP Basic нужны адрес прокси и логин")
        if form.password is not None:
            password = form.password.get_secret_value()
            if not password or any(ord(c) < 32 or ord(c) == 127 for c in password):
                raise ValueError("Введите пароль без управляющих символов")
            if not get_settings().session_secret:
                raise ValueError("Не настроен ключ шифрования STools")
            sealed = encrypt(password)
        elif not sealed or (form.address, form.username) != (previous.address, previous.username):
            raise ValueError("Введите пароль для указанного прокси и логина")
    else:
        config["username"] = ""
        sealed = ""
    return StoredProxy(**config, password=SecretStr(sealed))


def save_proxy(db: Session, form: ProxyUpdate, actor: str) -> ProxyView:
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": KEY})
    proxy = prepare_proxy(form, load_proxy(db))
    row = db.get(AppSetting, KEY) or AppSetting(key=KEY)
    row.value_json = json.dumps({**proxy.model_dump(), "password": proxy.password.get_secret_value()}, ensure_ascii=False)
    row.updated_at = dt.datetime.now(dt.UTC)
    row.updated_by = actor
    db.add(row)
    db.commit()
    return proxy.view()
