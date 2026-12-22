"""Один отчёт всегда строится в пределах одного прогона и его проверенных окон."""

from typing import Any

from fastapi import HTTPException
from sqlalchemy import case, distinct, func, or_, select
from sqlalchemy.orm import Session

from api.modules.siem.monitoring.collector import statements
from api.modules.siem.monitoring.models import SourceCount as C
from api.modules.siem.monitoring.models import SourceRun, SourceWindow


def view(run: SourceRun, assets: bool) -> dict[str, Any]:
    pdql, control = (
        statements(run.scope_filter) if assets or run.config["all_sources"] else ("", "")
    )
    return {
        "id": run.id,
        "status": run.status,
        "demo": run.demo,
        "from_ts": run.start,
        "to_ts": run.end,
        "windows": run.total,
        "completed": run.processed,
        "requests": run.requests,
        "progress": run.progress,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "error": run.error,
        "message": run.message,
        "note": run.note if assets else "",
        "all_sources": run.config["all_sources"],
        "targets": run.targets if assets else [],
        "pdql": pdql,
        "control": control,
        "problem": run.error
        or ("Проверены не все окна" if run.processed < (run.total or 0) else ""),
    }


def one(column: Any, default: Any = "") -> Any:
    return case((func.min(column) == func.max(column), func.min(column)), else_=default)


def registry(
    db: Session,
    where: list[Any],
    group: str,
    offset: int,
    limit: int,
    assets: bool,
    duration: int | None,
    step: int,
    events: int,
) -> dict[str, Any]:
    key = {"source": C.source_key, "device": C.device_key, "product": C.product_key}[group]
    window = (
        select(key.label("key"), C.ts, func.sum(C.count).label("n"))
        .where(*where)
        .group_by(key, C.ts)
        .subquery()
    )
    peak = select(window.c.key, func.max(window.c.n).label("n")).group_by(window.c.key).subquery()
    total = db.scalar(select(func.count()).select_from(peak))
    cols = ("host", "ip", "uuid", "vendor", "product", "subsystem")
    query = (
        select(
            key.label("key"),
            func.min(C.kind).label("kind"),
            *(one(getattr(C, name)).label(name) for name in cols),
            one(func.coalesce(C.asset_id, 0), 0).label("asset_id"),
            one(C.match, "mixed").label("match"),
            func.sum(C.count).label("count"),
            func.min(C.first_ms).label("first_ms"),
            func.max(C.last_ms).label("last_ms"),
            func.max(peak.c.n).label("peak"),
        )
        .join(peak, peak.c.key == key)
        .where(*where)
        .group_by(key)
        .order_by(func.sum(C.count).desc(), key)
        .offset(offset)
        .limit(limit)
    )
    items = []
    for result in db.execute(query).mappings():
        row = dict(result)
        row["asset_id"] = (row["asset_id"] or None) if assets else None
        if not assets:
            row["match"] = ""
        n = row["count"] = int(row["count"])
        row["eps"] = n / duration if duration else None
        row["peak"] = int(row["peak"]) / step if duration else None
        row["share"] = 100 * n / events if duration and events else None
        items.append(row)
    return {"total": total, "items": items}


def report(
    db: Session,
    assets: bool,
    run_id: int | None,
    q: str,
    kind: str | None,
    asset_id: int | None,
    source_key: str | None,
    group_by: str,
    offset: int,
    limit: int,
) -> dict[str, Any]:
    if asset_id and not assets:
        raise HTTPException(403, "Требуется доступ к активам")
    if run_id:
        run = db.get(SourceRun, run_id)
        if not run:
            raise HTTPException(404, "Запуск не найден")
    else:
        run = db.scalar(
            select(SourceRun)
            .where(SourceRun.status == "done", SourceRun.demo.is_(False))
            .order_by(SourceRun.end.desc(), SourceRun.id.desc())
            .limit(1)
        )
    summary: dict[str, Any] = {
        "events": 0,
        "eps": None,
        "peak": None,
        "devices": 0,
        "sources": 0,
        "internal": 0,
        "unknown": 0,
        "unmatched": 0,
        "expected": 0,
        "observed": 0,
    }
    if not run:
        return {
            "run": None,
            "summary": summary,
            "series": [],
            "missing": [],
            "items": [],
            "total": 0,
        }
    assert run.total is not None
    checked = set(
        db.scalars(select(SourceWindow.ts).where(SourceWindow.run_id == run.id).limit(run.total))
    )
    where: list[Any] = [C.run_id == run.id, C.ts.in_(checked)]
    complete = run.status == "done" and len(checked) == run.total
    duration = run.end - run.start if complete else None
    missing = []
    if assets and run.targets:
        # Охват пилота независим от фильтров таблицы. В демо нет внешних ключей Assets.
        field = C.host if run.demo else C.asset_id
        seen = set(
            db.scalars(
                select(distinct(field))
                .where(*where, C.kind == "source", field.is_not(None))
                .limit(101)
            )
        )
        absent = [t for t in run.targets if t["fqdn" if run.demo else "id"] not in seen]
        summary.update(expected=len(run.targets), observed=len(run.targets) - len(absent))
        if complete:
            missing = absent
    if kind:
        where.append(C.kind == kind)
    if q.strip():
        where.append(
            or_(
                *(
                    col.icontains(q.strip(), autoescape=True)
                    for col in (C.host, C.ip, C.uuid, C.vendor, C.product, C.subsystem)
                )
            )
        )
    if asset_id:
        where.append(C.asset_id == asset_id)
    if source_key:
        where.append(
            {"source": C.source_key, "device": C.device_key, "product": C.product_key}[group_by]
            == source_key
        )
    points = {
        ts: int(n)
        for ts, n in db.execute(
            select(C.ts, func.sum(C.count)).where(*where).group_by(C.ts).limit(run.total)
        )
    }
    series = []
    for ts in range(run.start, run.end, run.step):
        n = int(points.get(ts, 0)) if ts in checked else None
        series.append({"ts": ts, "count": n, "eps": n / run.step if n is not None else None})
    events = int(sum(points.values()))
    source = C.kind == "source"
    stats = db.execute(
        select(
            func.count(distinct(C.device_key)).filter(source),
            func.count(distinct(C.source_key)).filter(source),
            func.sum(C.count).filter(C.kind == "internal"),
            func.sum(C.count).filter(C.kind == "unknown"),
            func.count(distinct(C.source_key)).filter(source, C.asset_id.is_(None)),
        ).where(*where)
    ).one()
    summary.update(
        events=events,
        eps=events / duration if duration else None,
        peak=max(int(v["count"] or 0) for v in series) / run.step if duration else None,
        devices=stats[0],
        sources=stats[1],
        internal=int(stats[2] or 0),
        unknown=int(stats[3] or 0),
        unmatched=stats[4] if assets and not run.demo else 0,
    )
    return dict(
        run=view(run, assets),
        summary=summary,
        series=series,
        missing=missing,
        **registry(db, where, group_by, offset, limit, assets, duration, run.step, events),
    )
