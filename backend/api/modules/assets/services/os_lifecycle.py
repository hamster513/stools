"""Use the same calendar and local support decisions for Assets and Radar."""
from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import Integer, and_, any_, case, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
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
from api.timeutil import utcnow

STATUSES = ("eol", "ending", "limited", "supported", "unknown")


def save_identity(db: Session, asset_id: int, product: str, key: str, *, version_reported: bool) -> None:
    i = LifecycleIdentity
    stmt = pg_insert(i).values(asset_id=asset_id, product=product, key=key, version_reported=version_reported)
    db.execute(stmt.on_conflict_do_update(index_elements=[i.asset_id],
               set_={"product": stmt.excluded.product, "key": stmt.excluded.key, "version_reported": stmt.excluded.version_reported},
               where=or_(i.product != stmt.excluded.product, i.key != stmt.excluded.key,
                         i.version_reported != stmt.excluded.version_reported)))


def missing_version(asset_id: Any) -> Any:
    """No active VM/AD/InventoryFeed reported a release, regardless of calendar coverage."""
    i = LifecycleIdentity
    return ~select(1).select_from(i).where(i.asset_id == asset_id, i.version_reported.is_(True)).exists()


def states_query(as_of: dt.date | None = None) -> Any:
    day = literal(as_of) if as_of else func.current_date()
    r, a, e = LifecycleRelease, LifecycleAlias, LifecycleEntitlement
    status = case(
        (r.cycle.is_(None), "unknown"),
        (r.last_seen_at != LifecycleSource.last_success_at, "unknown"),
        # Astra publishes support deadlines for a specific certified supply. A
        # product name alone cannot establish that its final date applies here.
        (and_(r.product == "astra", LifecycleIdentity.key.like("se/%"),
              or_(e.confirmed.is_not(True), e.covered_until < day)), "unknown"),
        (and_(r.extended_until.is_not(None), day > r.extended_until), "eol"),
        (and_(r.limited_after.is_not(None), day > r.limited_after, day <= r.standard_until), "limited"),
        (day <= r.standard_until, case((func.coalesce(r.limited_after, r.standard_until) <= day + 90, "ending"), else_="supported")),
        (and_(r.extension == "entitlement", e.confirmed.is_(False), day > r.standard_until), "eol"),
        (and_(r.extension == "entitlement", e.confirmed.is_(True), day <= e.covered_until), "limited"),
        (r.extension == "entitlement", "unknown"),
        (and_(r.extension == "limited", day <= r.extended_until), "limited"),
        (and_(r.extension == "limited", r.extended_until.is_(None)), "unknown"),
        (or_(r.state == "eol", r.standard_until.is_not(None)), "eol"),
        (r.state == "supported", "supported"),
        else_="unknown",
    )
    return (select(Asset.id.label("asset_id"), status.label("status"),
                   LifecycleIdentity.version_reported.is_not(True).label("os_version_missing"), r.product, r.cycle,
                   r.standard_until, r.limited_after, r.extended_until, r.extension, r.source_url, r.source_note,
                   e.confirmed, e.covered_until, r.last_seen_at.label("source_checked_at"),
                   (r.last_seen_at == LifecycleSource.last_success_at).label("in_current_catalog"),
                   and_(r.product == "astra", LifecycleIdentity.key.like("se/%")).label("scope_unverified"))
            .select_from(Asset).outerjoin(LifecycleIdentity, LifecycleIdentity.asset_id == Asset.id)
            .outerjoin(a, and_(a.product == LifecycleIdentity.product, a.key == LifecycleIdentity.key))
            .outerjoin(r, and_(r.product == a.product, r.cycle == a.cycle))
            .outerjoin(e, and_(e.asset_id == Asset.id, e.product == r.product, e.cycle == r.cycle))
            .outerjoin(LifecycleSource, LifecycleSource.id == r.source_id)
            .where(Asset.merged_into.is_(None)))


def ids_for_status(values: Any, as_of: dt.date | None = None) -> Any:
    states = states_query(as_of).subquery()
    return select(states.c.asset_id).where(states.c.status.in_(values))


def eol_asset_ids(as_of: dt.date | None = None) -> Any:
    return ids_for_status(("eol",), as_of)


def status_by_asset(db: Session, ids: list[int]) -> dict[int, tuple[str, bool]]:
    if not ids:
        return {}
    states = states_query().subquery()
    result = db.execute(select(states.c.asset_id, states.c.status, states.c.os_version_missing)
                        .where(states.c.asset_id == any_(literal(ids, type_=ARRAY(Integer)))))
    return {aid: (status, missing) for aid, status, missing in result}


def lifecycle_detail(db: Session, asset_id: int, as_of: dt.date | None = None) -> dict[str, Any]:
    row = db.execute(states_query(as_of).where(Asset.id == asset_id)).mappings().one_or_none()
    if not row:
        return {"status": "unknown"}
    return {k: v.isoformat() if isinstance(v, dt.date) else v for k, v in row.items() if k != "asset_id"}


def set_entitlement(db: Session, asset_id: int, product: str, cycle: str,
                    confirmed: bool | None, covered_until: dt.date | None, actor: str) -> None:
    # Lock before reading the release so an OS upgrade cannot assign support to its successor.
    from api.modules.assets.services.assets import AssetConflict, AssetNotFound

    if db.scalar(select(Asset.id).where(Asset.id == asset_id, Asset.merged_into.is_(None)).with_for_update()) is None:
        raise AssetNotFound(asset_id)
    row = lifecycle_detail(db, asset_id)
    if (row.get("product"), row.get("cycle"), row.get("extension")) != (product, cycle, "entitlement"):
        raise AssetConflict("Выпуск ОС изменился или не предусматривает договорной поддержки. Обновите карточку.")
    if (confirmed is True) != (covered_until is not None):
        raise ValueError("Для подтверждённой подписки укажите последний оплаченный день")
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
        entitlement.verified_at, entitlement.verified_by = utcnow(), actor
    db.flush()
