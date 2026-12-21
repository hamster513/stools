"""Install source snapshots atomically and retain good data after a failed update."""
from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session

from api.modules.assets.core.lifecycle_identity import release_aliases
from api.modules.assets.models import (
    LifecycleAlias,
    LifecycleRelease,
    LifecycleSource,
)
from api.modules.assets.services.os_lifecycle_backfill import backfill_os_identities


def _update_aliases(db: Session, product: str) -> None:
    r = LifecycleRelease
    aliases = release_aliases(product, [(cycle, build) for cycle, build in db.execute(
        select(r.cycle, r.build).where(r.product == product))])
    db.execute(delete(LifecycleAlias).where(LifecycleAlias.product == product))
    if aliases:
        db.execute(insert(LifecycleAlias), [{"product": product, "key": key, "cycle": cycle} for key, cycle in aliases.items()])


def apply_catalog(db: Session, catalog: dict[str, Any]) -> dict[str, Any]:
    # Both network updates and offline batches use this lock through commit.
    db.execute(select(func.pg_advisory_xact_lock(0x454F4C31)))
    stamp = dt.datetime.fromisoformat(catalog["generated_at"]).astimezone(dt.UTC)
    applied = unchanged = good = 0
    touched: set[str] = set()
    errors = []
    for data in catalog["sources"]:
        sid = data["id"]
        source = db.get(LifecycleSource, sid)
        # A delayed successful snapshot can fill a failed check if newer than the last good one.
        if source is not None and stamp < source.checked_at and (
            data.get("error") or (source.last_success_at and stamp <= source.last_success_at)
        ):
            unchanged += len(data["records"])
            continue
        if source is None:
            source = LifecycleSource(id=sid, source_url=data["source_url"], checked_at=stamp)
            db.add(source)
        recent = stamp >= source.checked_at
        error = data.get("error") or (None if data["records"] else "пустой справочник")
        if error:
            errors.append(f"{sid}: {error}")
            if recent and stamp != source.last_success_at:
                source.checked_at, source.error = stamp, error
            continue
        good += 1
        if recent:
            source.checked_at, source.error = stamp, None
        if source.last_success_at and stamp <= source.last_success_at:
            unchanged += len(data["records"])
            continue
        previous_success = source.last_success_at
        source.last_success_at, source.source_url = stamp, data["source_url"]
        db.flush()
        existing = {(row.product, row.cycle): row for row in
                    db.scalars(select(LifecycleRelease).where(LifecycleRelease.source_id == sid))}
        incoming = {(r["product"], r["cycle"]) for r in data["records"]}
        withdrawn = sum(row.last_seen_at == previous_success for key, row in existing.items() if key not in incoming)
        if withdrawn:
            source.updated_at = stamp
            applied += withdrawn
        for record in data["records"]:
            product, cycle = record["product"], record["cycle"]
            values = {k: record.get(k) for k in ("extension", "state", "source_note", "source_url", "build")}
            values["support_options"] = record.get("support_options", {})
            for key in ("standard_until", "extended_until", "limited_after"):
                values[key] = dt.date.fromisoformat(record[key]) if record.get(key) else None
            release = existing.get((product, cycle))
            if (release is not None and release.last_seen_at == previous_success
                    and all(getattr(release, k) == v for k, v in values.items())):
                release.last_seen_at = stamp
                unchanged += 1
                continue
            if release is None:
                release = LifecycleRelease(product=product, cycle=cycle, source_id=sid)
                db.add(release)
            release.last_seen_at = stamp
            for k, v in values.items():
                setattr(release, k, v)
            source.updated_at = stamp
            touched.add(product)
            applied += 1
    db.flush()
    for product in sorted(touched):
        _update_aliases(db, product)
    if good:
        backfill_os_identities(db.connection(), include_label=True)
    total = db.scalar(select(func.count()).select_from(LifecycleRelease).join(LifecycleSource)
                      .where(LifecycleRelease.last_seen_at == LifecycleSource.last_success_at)) or 0
    status = ("partial" if good else "failed") if errors else ("applied" if applied else "unchanged")
    return {"status": status, "applied": applied, "unchanged": unchanged, "errors": errors, "total": total}


def catalog_status(db: Session) -> dict[str, Any]:
    r = LifecycleRelease
    counts = {sid: n for sid, n in db.execute(select(r.source_id, func.count()).join(LifecycleSource)
              .where(r.last_seen_at == LifecycleSource.last_success_at).group_by(r.source_id))}
    sources = []
    for row in db.scalars(select(LifecycleSource).order_by(LifecycleSource.id)):
        sources.append({"id": row.id, "source_url": row.source_url, "count": counts.get(row.id, 0), "error": row.error,
                        **{k: getattr(row, k).isoformat() if getattr(row, k) else None
                           for k in ("checked_at", "updated_at", "last_success_at")}})
    return {"total": sum(counts.values()), "sources": sources,
            **{k: max((s[k] for s in sources if s[k]), default=None) for k in ("checked_at", "updated_at")}}
