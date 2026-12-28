"""Read-only owner and AD contact projections for TheWASP."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Literal, NotRequired, TypedDict

from pydantic import AfterValidator, BaseModel, Field, StringConstraints
from sqlalchemy import ColumnElement, Select, func, select, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased

from api.modules.assets.core.matching import normalize_ip
from api.modules.assets.models import (
    AssetObservation,
    AssetUser,
    AssetUserHost,
    AssetUserObservation,
)
from api.routers.irp_assets import asset_summary, resolve_assets

SAM = re.compile(r"[A-Za-z0-9._-]{1,255}")
OWNER_ROLES = ("Primary owner", "Secondary owner")
MAX_OWNERS = 5
LIVE_AD = (
    AssetUserObservation.source == "ad", AssetUserObservation.gone_at.is_(None),
    AssetUser.merged_into.is_(None), AssetUser.local.is_(False), AssetUser.domain != "",
)


class OwnerDataError(ValueError):
    """A live InventoryFeed row has an invalid owner projection."""


def _nonblank(host: str) -> str:
    if not host.strip():
        raise ValueError("host must not be blank")
    return host


Host = Annotated[str, StringConstraints(strict=True, min_length=1, max_length=255), AfterValidator(_nonblank)]


class OwnersRequest(BaseModel):
    hosts: list[Host] = Field(min_length=1, max_length=200)


class OwnerContact(TypedDict):
    id: str
    login: str
    name: NotRequired[str]
    email: NotRequired[str]


class Owner(OwnerContact):
    manager: OwnerContact | None
    unit: str | None


class OwnerAsset(TypedDict):
    id: str
    name: str
    fqdn: str
    ip: str


class OwnerResult(BaseModel):
    host: str
    status: Literal["ok", "no_owner", "not_found", "ambiguous", "not_configured", "error"]
    asset: OwnerAsset | None = None
    owners: list[Owner] = Field(default_factory=list)


class OwnersResponse(BaseModel):
    contract_version: Literal["1.1"] = "1.1"
    results: list[OwnerResult]


def _text(value: object) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def _login(value: object) -> str | None:
    return value if isinstance(value, str) and SAM.fullmatch(value) else None


def _boolean(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _groups(value: object) -> list[str] | None:
    return value if isinstance(value, list) and all(isinstance(name, str) for name in value) else None


@dataclass(frozen=True)
class _AdContact:
    id: int
    login: str | None
    name: str | None
    mail: str | None

    def owner_contact(self) -> OwnerContact:
        assert self.login is not None
        contact: OwnerContact = {"id": str(self.id), "login": self.login}
        if self.name:
            contact["name"] = self.name
        if self.mail:
            contact["email"] = self.mail
        return contact

    def account_contact(self) -> dict[str, object]:
        contact = dict(self.owner_contact())
        if self.mail:
            contact["mail"] = contact.pop("email")
        return contact


@dataclass(frozen=True)
class _AdAccount:
    contact: _AdContact
    manager: _AdContact | None
    data: dict[str, object]


def _latest_live_ad() -> ColumnElement[bool]:
    """Exclude superseded DNs and logins when matching live observations."""
    o = AssetUserObservation
    newer = aliased(o)
    return ~select(newer.id).where(
        newer.user_id == o.user_id, newer.source == "ad", newer.gone_at.is_(None),
        tuple_(newer.seen_at, newer.id) > tuple_(o.seen_at, o.id),
    ).exists()


def _ad_contacts(db: Session, user_ids: Sequence[int]) -> dict[int, _AdAccount]:
    """Read the latest AD contacts and resolve manager DNs across live domain accounts."""
    if not user_ids:
        return {}
    o = AssetUserObservation
    rows = db.execute(
        select(o.user_id, AssetUser.display_name, o.data)
        .join(AssetUser, AssetUser.id == o.user_id)
        .where(*LIVE_AD, o.user_id.in_(user_ids))
        .distinct(o.user_id).order_by(o.user_id, o.seen_at.desc(), o.id.desc())
    )
    contacts = [(uid, name, data if isinstance(data, dict) else {}) for uid, name, data in rows]

    dn_key = func.lower(o.data["dn"].as_string())
    dns = {dn.lower() for _, _, data in contacts if (dn := _text(data.get("manager")))}
    managers: dict[str, list[_AdContact]] = defaultdict(list)
    if dns:
        for dn, user_id, login, name, mail in db.execute(
            select(dn_key, o.user_id, o.data["sam"], AssetUser.display_name, o.data["mail"])
            .join(AssetUser, AssetUser.id == o.user_id)
            .where(*LIVE_AD, dn_key.in_(sorted(dns)), _latest_live_ad())
        ):
            managers[dn].append(_AdContact(user_id, _login(login), _text(name), _text(mail)))

    results = {}
    for user_id, name, data in contacts:
        matches = managers.get((_text(data.get("manager")) or "").lower(), [])
        manager = matches[0] if len(matches) == 1 and matches[0].login is not None else None
        contact = _AdContact(user_id, _login(data.get("sam")), _text(name), _text(data.get("mail")))
        results[user_id] = _AdAccount(contact, manager, data)
    return results


def account_details(db: Session, users: Sequence[AssetUser]) -> dict[int, dict[str, object]]:
    contacts = _ad_contacts(db, [user.id for user in users])
    details: dict[int, dict[str, object]] = {}
    for user in users:
        account = contacts.get(user.id)
        data = account.data if account else {}
        details[user.id] = {
            "display_name": _text(user.display_name),
            "mail": account.contact.mail if account else None,
            "privileged": user.privileged,
            "manager": account.manager.account_contact() if account and account.manager else None,
            "title": _text(data.get("title")),
            "department": _text(data.get("department")),
            "groups": _groups(data.get("groups")),
            "groups_truncated": _boolean(data.get("groups_truncated")),
            "privileged_groups": _groups(data.get("privileged_groups")),
            "privileged_groups_truncated": _boolean(data.get("privileged_groups_truncated")),
            "password_last_set": _text(data.get("password_last_set")),
            "password_expires_at": _text(data.get("password_expires_at")),
            "password_never_expires": _boolean(data.get("password_never_expires")),
            "last_logon_at": _text(data.get("last_logon")),
            "locked": _boolean(data.get("locked")),
        }
    return details


def _owner_links(db: Session, asset_ids: Sequence[int]) -> dict[int, list[tuple[int, int]]]:
    """Collect priority and linked user IDs for live inventory and explicit KSC owners."""
    links: dict[int, list[tuple[int, int]]] = defaultdict(list)
    observation = AssetObservation
    for asset_id, extra in db.execute(
        select(observation.asset_id, observation.extra).where(
            observation.asset_id.in_(asset_ids), observation.source == "inventoryfeed", observation.gone_at.is_(None),
        )
    ):
        owners = extra.get("owners", {}) if isinstance(extra, dict) else None
        if not isinstance(owners, dict):
            raise OwnerDataError("invalid inventory owner data")
        for priority, role in enumerate(OWNER_ROLES):
            owner = owners.get(role, {})
            if not isinstance(owner, dict):
                raise OwnerDataError("invalid inventory owner data")
            if owner.get("status") == "matched":
                user_id = owner.get("user_id")
                if type(user_id) is not int or not 0 < user_id < 2**31:
                    raise OwnerDataError("invalid inventory owner data")
                links[asset_id].append((priority, user_id))

    link = AssetUserHost
    for asset_id, user_id in db.execute(
        select(link.asset_id, link.user_id).where(
            link.asset_id.in_(asset_ids), link.source == "ksc", link.kind == "owner", link.gone_at.is_(None),
        )
    ):
        links[asset_id].append((len(OWNER_ROLES), user_id))
    return links


def canonical_user_links(linked_ids: Select[Any] | Sequence[int]) -> Select[Any]:
    u = AssetUser
    chain = (
        select(u.id.label("linked_id"), u.id, u.merged_into)
        .where(u.id.in_(linked_ids)).cte(recursive=True)
    )
    chain = chain.union(select(chain.c.linked_id, u.id, u.merged_into).join(chain, chain.c.merged_into == u.id))
    return select(chain.c.linked_id, chain.c.id).where(chain.c.merged_into.is_(None))


def _canonical_users(db: Session, linked_ids: set[int]) -> dict[int, int]:
    rows = db.execute(canonical_user_links(sorted(linked_ids)))
    return {linked_id: user_id for linked_id, user_id in rows}


def owners_for_assets(db: Session, asset_ids: Sequence[int]) -> dict[int, list[Owner]]:
    results: dict[int, list[Owner]] = {asset_id: [] for asset_id in asset_ids}
    if not asset_ids:
        return results
    links = _owner_links(db, asset_ids)
    if not links:
        return results

    users = _canonical_users(db, {user_id for items in links.values() for _, user_id in items})
    contacts = _ad_contacts(db, sorted(set(users.values())))
    sams = {ad.contact.login.lower() for ad in contacts.values() if ad.contact.login is not None}
    if not sams:
        return results

    # A bare SAM is only safe if it denotes one live domain account.
    o = AssetUserObservation
    sam_key = func.lower(o.data["sam"].as_string())
    live: dict[str, set[int]] = defaultdict(set)
    for user_id, sam in db.execute(
        select(o.user_id, sam_key).join(AssetUser, AssetUser.id == o.user_id)
        .where(*LIVE_AD, sam_key.in_(sorted(sams)), _latest_live_ad())
    ):
        live[sam].add(user_id)

    for asset_id, items in links.items():
        ranked = []
        for priority, linked_id in items:
            user_id = users.get(linked_id)
            if user_id is None or user_id not in contacts:
                continue
            contact = contacts[user_id].contact
            if contact.login is not None and live[contact.login.lower()] == {user_id}:
                ranked.append((priority, contact.login.lower(), user_id))
        selected = list(dict.fromkeys(user_id for _, _, user_id in sorted(ranked)))
        for user_id in selected[:MAX_OWNERS]:
            ad = contacts[user_id]
            results[asset_id].append({
                **ad.contact.owner_contact(),
                "manager": ad.manager.owner_contact() if ad.manager else None,
                "unit": _text(ad.data.get("department")),
            })
    return results


def _owner_batch(db: Session, asset_ids: Sequence[int]) -> dict[int, list[Owner] | None]:
    if not asset_ids:
        return {}
    try:
        batch = owners_for_assets(db, asset_ids)
    except (SQLAlchemyError, OwnerDataError):
        db.rollback()
    else:
        return {asset_id: owners for asset_id, owners in batch.items()}

    # Retry individually to keep a malformed row or failed read from hiding other owners.
    results: dict[int, list[Owner] | None] = {}
    for asset_id in asset_ids:
        try:
            results[asset_id] = owners_for_assets(db, [asset_id])[asset_id]
        except (SQLAlchemyError, OwnerDataError):
            db.rollback()
            results[asset_id] = None
    return results


def asset_owners(db: Session, payload: OwnersRequest, scopes: frozenset[str]) -> OwnersResponse:
    if "owners" not in scopes:
        return OwnersResponse(results=[OwnerResult(host=host, status="not_configured") for host in payload.hosts])

    rows = []
    unresolved: dict[int, int] = {}
    for index, host in enumerate(payload.hosts):
        value = host.strip()
        ip = normalize_ip(value) if "%" not in value else ""
        try:
            matches = resolve_assets(db, "ip" if ip else "host", ip or value, limit=2)
            if not matches:
                rows.append(OwnerResult(host=host, status="not_found"))
            elif len(matches) > 1:
                rows.append(OwnerResult(host=host, status="ambiguous"))
            else:
                asset = matches[0]
                unresolved[index] = asset.id
                rows.append(OwnerResult.model_validate({
                    "host": host, "status": "no_owner", "asset": asset_summary(asset),
                }))
        except SQLAlchemyError:
            db.rollback()
            rows.append(OwnerResult(host=host, status="error"))

    owners_by_asset = _owner_batch(db, list(dict.fromkeys(unresolved.values())))
    for index, asset_id in unresolved.items():
        owner_data = owners_by_asset[asset_id]
        if owner_data is None:
            rows[index] = OwnerResult(host=rows[index].host, status="error")
        elif owner_data:
            rows[index] = OwnerResult.model_validate({
                "host": rows[index].host, "status": "ok", "asset": rows[index].asset, "owners": owner_data,
            })
    return OwnersResponse(results=rows)
