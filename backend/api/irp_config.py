"""One authoritative TheWASP service policy for HTTP and the VM snapshot worker."""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, get_args

from fastapi import HTTPException
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from api.crypto import PREFIX, decrypt, encrypt
from api.db.models import AppSetting
from api.settings import Settings

KEY = "thewasp"
policy_changed = threading.Event()
Scope = Literal[
    "assets", "accounts", "av", "vm", "attack", "owners", "exposure", "software", "vm_findings",
    "siem_coverage", "network_path", "firewall_access",
]
SCOPES: tuple[Scope, ...] = get_args(Scope)


class Stored(BaseModel, extra="forbid"):
    token: str = Field(repr=False)
    scopes: list[Scope]
    revision: str = Field(min_length=1)
    token_changed_at: datetime | None
    feed_epoch: str


@dataclass(frozen=True, repr=False)
class Policy:
    settings: Settings
    revision: str
    token_changed_at: datetime | None

    @property
    def scopes(self) -> list[Scope]:
        enabled = {s.strip() for s in self.settings.irp_enrichment_scopes.split(",")}
        return [s for s in SCOPES if s in enabled]


def load(db: Session, base: Settings, *, lock: bool = False) -> Policy:
    if lock:
        # Also serializes the first write (when there is no row to lock) with VM publication.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext('stools.thewasp.policy'))"))
    raw = db.scalar(select(AppSetting.value_json).where(AppSetting.key == KEY))
    if raw is None:
        return Policy(base, "environment", None)
    try:
        row = Stored.model_validate_json(raw)
        if row.token and not row.token.startswith(PREFIX):
            raise ValueError
        token = decrypt(row.token)
    except ValueError:
        # An unreadable database policy must never reactivate a superseded environment token.
        raise HTTPException(503, "Настройки TheWASP недоступны. Проверьте ключ шифрования STools.") from None
    effective = base.model_copy(update={
        "irp_service_token": SecretStr(token), "irp_enrichment_scopes": ",".join(row.scopes),
    })
    effective._irp_feed_epoch = row.feed_epoch
    return Policy(effective, row.revision, row.token_changed_at)


def prepare(current: Policy, scopes: list[Scope], replacement: str) -> tuple[Stored, str]:
    old = current.settings.irp_service_token.get_secret_value()
    token = replacement or old
    if token and not current.settings.session_secret:
        raise HTTPException(503, "Для сохранения токена задайте STOOLS_SESSION_SECRET.")
    sealed = encrypt(token)
    if token and not sealed.startswith(PREFIX):
        raise HTTPException(503, "Не удалось защитить токен TheWASP.")
    rotated = not secrets.compare_digest(old.encode(), token.encode())
    before, after = set(current.scopes), set(scopes)
    revision = secrets.token_hex(16)
    changed = rotated or bool((before ^ after) & {"vm_findings", "exposure"})
    stored = Stored(
        token=sealed, scopes=[s for s in SCOPES if s in after], revision=revision,
        token_changed_at=datetime.now(UTC) if rotated else current.token_changed_at,
        feed_epoch=revision if changed else current.settings._irp_feed_epoch,
    )
    actions = ["TheWASP"]
    if rotated:
        actions.append("токен заменён" if old else "токен задан")
    if added := sorted(after - before):
        actions.append("добавлены " + ", ".join(added))
    if removed := sorted(before - after):
        actions.append("отозваны " + ", ".join(removed))
    if len(actions) == 1:
        actions.append("настройки сохранены")
    return stored, " · ".join(actions)
