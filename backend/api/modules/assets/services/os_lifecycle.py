"""Use the same calendar and local support decisions for Assets and Radar."""
from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import Date, Integer, and_, any_, case, cast, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from api.modules.assets.models import (
    Asset,
    LifecycleAlias,
    LifecycleEntitlement,
    LifecycleIdentity,
    LifecycleRelease,
    LifecycleSource,
)
from api.modules.assets.services import os_filters
from api.timeutil import utcnow

STATUSES = ("eol", "ending", "limited", "supported", "unknown")


def save_identity(db: Session, asset_id: int, product: str, key: str, *, release_label: str | None) -> None:
    i = LifecycleIdentity
    stmt = pg_insert(i).values(asset_id=asset_id, product=product, key=key, version_reported=release_label is not None,
                               release_label=release_label)
    db.execute(stmt.on_conflict_do_update(index_elements=[i.asset_id],
               set_={"product": stmt.excluded.product, "key": stmt.excluded.key, "version_reported": stmt.excluded.version_reported,
                     "release_label": stmt.excluded.release_label},
               where=or_(i.product != stmt.excluded.product, i.key != stmt.excluded.key,
                         i.version_reported != stmt.excluded.version_reported,
                         i.release_label.is_distinct_from(stmt.excluded.release_label))))


def missing_version(asset_id: Any) -> Any:
    """No active VM/AD/InventoryFeed reported a release, regardless of calendar coverage."""
    i = LifecycleIdentity
    return ~select(1).select_from(i).where(i.asset_id == asset_id, i.version_reported.is_(True)).exists()


def states_query(as_of: dt.date | None = None) -> Any:
    day = cast(as_of, Date) if as_of else func.current_date()
    r, a, e = LifecycleRelease, LifecycleAlias, LifecycleEntitlement
    program_until = r.support_options[e.program]["until"].as_string()
    program_valid = or_(r.product != "rhel", r.support_options == cast(literal("{}"), JSONB),
        and_(e.program.is_not(None), r.support_options[e.program].is_not(None),
             or_(program_until.is_(None), e.covered_until <= cast(program_until, Date))))
    status = case(
        (r.cycle.is_(None), "unknown"),
        (r.last_seen_at != LifecycleSource.last_success_at, "unknown"),
        # Astra publishes support deadlines for a specific certified supply. A
        # product name alone cannot establish that its final date applies here.
        (and_(r.product == "astra", LifecycleIdentity.key.like("se/%"),
              or_(e.confirmed.is_not(True), e.covered_until < day)), "unknown"),
        (and_(r.product == "rhel", r.state == "supported"), "supported"),
        (and_(r.extended_until.is_not(None), day > r.extended_until), "eol"),
        (and_(r.limited_after.is_not(None), day > r.limited_after, day <= r.standard_until), "limited"),
        (day <= r.standard_until, case((func.coalesce(r.limited_after, r.standard_until) <= day + 90, "ending"), else_="supported")),
        (and_(r.extension == "entitlement", e.confirmed.is_(False), day > r.standard_until), "eol"),
        (and_(r.extension == "entitlement", e.confirmed.is_(True), program_valid, day <= e.covered_until), "limited"),
        (r.extension == "entitlement", "unknown"),
        (and_(r.extension == "limited", day <= r.extended_until), "limited"),
        (and_(r.extension == "limited", r.extended_until.is_(None)), "unknown"),
        (or_(r.state == "eol", r.standard_until.is_not(None)), "eol"),
        (r.state == "supported", "supported"),
        else_="unknown",
    )
    reason = case(
        (LifecycleIdentity.version_reported.is_not(True), "version_missing"),
        (or_(LifecycleIdentity.product.is_(None), LifecycleIdentity.product == ""), "identity_unrecognized"),
        (and_(LifecycleIdentity.product == "rhel", ~LifecycleIdentity.key.contains(".")), "minor_missing"),
        (LifecycleSource.last_success_at.is_(None), "catalog_unavailable"),
        (r.cycle.is_(None), "release_missing"),
        (r.last_seen_at != LifecycleSource.last_success_at, "release_withdrawn"),
        (and_(r.product == "astra", LifecycleIdentity.key.like("se/%")), "scope_unverified"),
        (and_(r.extension == "entitlement", e.confirmed.is_(True), ~program_valid), "program_unverified"),
        (and_(r.extension == "entitlement", e.confirmed.is_(True), e.covered_until < day), "subscription_expired"),
        (r.extension == "entitlement", "subscription_unverified"),
        else_="calendar_incomplete",
    )
    return (select(Asset.id.label("asset_id"), status.label("status"), reason.label("reason_code"),
                   os_filters.label().label("os_label"),
                   LifecycleIdentity.product.label("identified_product"), LifecycleIdentity.key.label("identified_release"),
                   LifecycleSource.error.label("catalog_error"), r.support_options, e.program,

                   LifecycleIdentity.version_reported.is_not(True).label("os_version_missing"), r.product, r.cycle,
                   r.standard_until, r.limited_after, r.extended_until, r.extension, r.source_url, r.source_note,
                   e.confirmed, e.covered_until, r.last_seen_at.label("source_checked_at"),
                   (r.last_seen_at == LifecycleSource.last_success_at).label("in_current_catalog"),
                   and_(r.product == "astra", LifecycleIdentity.key.like("se/%")).label("scope_unverified"))
            .select_from(Asset).outerjoin(LifecycleIdentity, LifecycleIdentity.asset_id == Asset.id)
            .outerjoin(a, and_(a.product == LifecycleIdentity.product, a.key == LifecycleIdentity.key))
            .outerjoin(r, and_(r.product == a.product, r.cycle == a.cycle))
            .outerjoin(e, and_(e.asset_id == Asset.id, e.product == r.product, e.cycle == r.cycle))
            .outerjoin(LifecycleSource, LifecycleSource.id == func.coalesce(r.source_id, LifecycleIdentity.product))
            .where(Asset.merged_into.is_(None)))


def ids_for_status(values: Any, as_of: dt.date | None = None) -> Any:
    states = states_query(as_of).subquery()
    return select(states.c.asset_id).where(states.c.status.in_(values))


def eol_asset_ids(as_of: dt.date | None = None) -> Any:
    return ids_for_status(("eol",), as_of)


def status_by_asset(db: Session, ids: list[int]) -> dict[int, tuple[str, bool, str]]:
    if not ids:
        return {}
    states = states_query(db.info.get("radar_as_of")).subquery()
    result = db.execute(select(states.c.asset_id, states.c.status, states.c.os_version_missing, states.c.os_label)
                        .where(states.c.asset_id == any_(literal(ids, type_=ARRAY(Integer)))))
    return {aid: (status, missing, name) for aid, status, missing, name in result}


def lifecycle_detail(db: Session, asset_id: int, as_of: dt.date | None = None) -> dict[str, Any]:
    row = db.execute(states_query(as_of or db.info.get("radar_as_of")).where(Asset.id == asset_id)).mappings().one_or_none()
    if not row:
        return {"status": "unknown"}
    result = {k: v.isoformat() if isinstance(v, dt.date) else v for k, v in row.items() if k != "asset_id"}
    code = result["reason_code"] if result["status"] == "unknown" else None
    release = " ".join(filter(None, (result["identified_product"], result["identified_release"])))
    reasons = {
        "version_missing": "В активных данных VM, AD и InventoryFeed нет версии ОС. Нужен повторный сбор с версией выпуска (Host.OsVersion для VM).",
        "identity_unrecognized": "Название, редакция или версия ОС не сопоставлены однозначно с поддерживаемым семейством. Проверьте выпуск, указанный источником.",
        "minor_missing": f"Указана только основная ветка {release}. Для RHEL нужен промежуточный выпуск, например 8.10; сроки 8.8 и 8.10 различаются.",
        "catalog_unavailable": f"Справочник для {release} ещё не был успешно загружен. Обновите справочник сроков поддержки ОС в VM.",
        "release_missing": f"В загруженном справочнике нет подходящей записи для {release}. Обновите справочник; проверьте версию и редакцию ОС.",
        "release_withdrawn": "В последней успешной публикации источника этого выпуска больше нет. Показаны последние известные даты.",
        "scope_unverified": "Не подтверждён вариант поставки Astra Linux. Календарь относится к сертифицированной заводской партии.",
        "program_unverified": "Подписка не сопоставлена с программой поддержки этого выпуска. Укажите EUS, Enhanced EUS или другую действующую программу и оплаченный срок.",
        "subscription_expired": "Подтверждённый оплаченный срок подписки истёк. Проверьте продление договора и обновите дату.",
        "subscription_unverified": "Обычная поддержка этого выпуска закончилась. Наличие подходящей программы у вендора не подтверждает подписку хоста; укажите программу и оплаченный срок либо отсутствие подписки.",
        "calendar_incomplete": "Источник не опубликовал достаточных сведений о сроке поддержки этого выпуска.",
    }
    result["reason_code"], result["reason"] = code, reasons.get(code)
    return result


def set_entitlement(db: Session, asset_id: int, product: str, cycle: str,
                    confirmed: bool | None, covered_until: dt.date | None, actor: str, program: str | None = None) -> None:
    # Lock before reading the release so an OS upgrade cannot assign support to its successor.
    from api.modules.assets.services.assets import AssetConflict, AssetNotFound

    if db.scalar(select(Asset.id).where(Asset.id == asset_id, Asset.merged_into.is_(None)).with_for_update()) is None:
        raise AssetNotFound(asset_id)
    row = lifecycle_detail(db, asset_id)
    if (row.get("product"), row.get("cycle"), row.get("extension")) != (product, cycle, "entitlement"):
        raise AssetConflict("Выпуск ОС изменился или не предусматривает договорной поддержки. Обновите карточку.")
    if (confirmed is True) != (covered_until is not None):
        raise ValueError("Для подтверждённой подписки укажите последний оплаченный день")
    options = row.get("support_options") or {}
    if confirmed is True and options:
        if program not in options:
            raise ValueError("Выберите программу поддержки именно этого выпуска ОС")
        limit = options[program]["until"]
        if limit and covered_until and covered_until > dt.date.fromisoformat(limit):
            raise ValueError("Оплаченный срок выходит за пределы выбранной программы поддержки")
    elif program is not None:
        raise ValueError("Программу можно указать только для подтверждённой подписки с известными условиями")
    if covered_until and row.get("extended_until") and covered_until > dt.date.fromisoformat(row["extended_until"]):
        raise ValueError("Срок подписки выходит за опубликованный производителем период")
    entitlement = db.get(LifecycleEntitlement, (asset_id, product, cycle))
    if confirmed is None:
        if entitlement:
            db.delete(entitlement)
    else:
        if entitlement is None:
            entitlement = LifecycleEntitlement(asset_id=asset_id, product=product, cycle=cycle)
            db.add(entitlement)
        entitlement.confirmed, entitlement.covered_until = confirmed, covered_until
        entitlement.program = program
        entitlement.verified_at, entitlement.verified_by = utcnow(), actor
    db.flush()
