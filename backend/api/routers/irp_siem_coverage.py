"""Count stored, verified SIEM windows. Never contact the collector or mix runs."""
from datetime import datetime
from ipaddress import ip_address

from sqlalchemy import Select, and_, or_, select
from sqlalchemy.orm import Session

from api.modules.siem.monitoring.identity import Matcher
from api.modules.siem.monitoring.models import SourceCount, SourceRun, SourceWindow
from api.modules.siem.monitoring.service import VERSION
from api.routers.irp_assets import _inet
from api.routers.irp_context import MAX_EVENTS, ContextMissing, Period, SiemCoverage

MAX_GROUPS = 50_000
MAX_REPORTS = 32


def reports() -> Select[tuple[SourceRun]]:
    return select(SourceRun).where(
        SourceRun.demo.is_(False), SourceRun.kind == "sources", SourceRun.version == VERSION,
        SourceRun.status.in_(("done", "cancelled", "failed")), SourceRun.finished_at.is_not(None),
    )


def coverage(db: Session, query: Period) -> SiemCoverage | ContextMissing:
    start, end = datetime.fromisoformat(query.start), datetime.fromisoformat(query.end)
    if start.microsecond or end.microsecond:
        return ContextMissing(query=query, status="not_configured")
    begin, stop = int(start.timestamp()), int(end.timestamp())
    # Prefer a report covering the entire period, then the most recently completed one.
    candidates = reports().where(SourceRun.start < stop, SourceRun.end > begin).order_by(
        and_(SourceRun.start <= begin, SourceRun.end >= stop).desc(),
        SourceRun.finished_at.desc(), SourceRun.id.desc(),
    ).limit(MAX_REPORTS + 1)
    ip = str(ip_address(query.source_ip))
    eligible = False
    for index, run in enumerate(db.scalars(candidates)):
        if index == MAX_REPORTS:
            return ContextMissing(query=query, status="error")
        step = run.step
        if step <= 0 or run.end <= run.start or (run.end - run.start) % step:
            return ContextMissing(query=query, status="error")
        if (begin - run.start) % step or (stop - begin) % step:
            continue
        expected = (stop - begin) // step
        if not 1 <= expected <= 10080:
            continue
        eligible = True
        matcher = Matcher(run.targets)
        owners = matcher.by_ip.get(ip, set())
        if ip in matcher.shared_ips or len(owners) > 1:
            return ContextMissing(query=query, status="ambiguous")
        if not owners and run.config.get("all_sources") is not True:
            continue
        result = _read(db, query, run, ip, next(iter(owners), None), begin, stop, expected)
        if result is not None:
            return result
    return ContextMissing(query=query, status="not_found" if eligible else "not_configured")


def _read(db: Session, query: Period, run: SourceRun, ip: str, owner: int | None,
          begin: int, stop: int, expected: int) -> SiemCoverage | ContextMissing | None:
    windows = set(db.scalars(select(SourceWindow.ts).where(
        SourceWindow.run_id == run.id, SourceWindow.ts >= begin, SourceWindow.ts < stop,
    ).limit(expected + 1)))
    if any((ts - begin) % run.step or not run.start <= ts < run.end for ts in windows):
        return ContextMissing(query=query, status="error")

    # Use the association made during collection, not the current owner of a recycled IP.
    c = SourceCount
    match = _inet(c.ip) == ip
    if owner is not None:
        match = or_(match, and_(c.ip == "", c.asset_id == owner))
    rows = db.scalars(select(c).where(
        c.run_id == run.id, c.ts.in_(windows), c.kind == "source", match,
    ).limit(MAX_GROUPS + 1)) if windows else ()
    identities: set[tuple[str, int | str]] = set()
    seen: dict[tuple[int, str, str, str, str, str], int] = {}
    for i, row in enumerate(rows):
        if i >= MAX_GROUPS or row.count < 0:
            return ContextMissing(query=query, status="error")
        if row.match in ("ambiguous", "conflict") or (owner and row.asset_id is not None and row.asset_id != owner):
            return ContextMissing(query=query, status="ambiguous")
        if row.match == "stale":
            return ContextMissing(query=query, status="not_configured")
        identities.add(("asset", row.asset_id) if row.asset_id else ("device", row.device_key))
        if len(identities) > 1:
            return ContextMissing(query=query, status="ambiguous")
        key = (row.ts, row.source_key, row.ip, row.host, row.uuid, row.generator)
        if seen.setdefault(key, row.count) != row.count:
            return ContextMissing(query=query, status="error")
    if not identities and owner is None:
        return None
    if owner is not None and not identities:
        # Without events, a stale address alone cannot establish that the device was monitored.
        _, reason = Matcher(run.targets).match({"ip": ip, "last_ms": min(stop, run.end) * 1000})
        if reason == "stale":
            return ContextMissing(query=query, status="not_configured")
    total = sum(seen.values())
    if total > MAX_EVENTS or not run.finished_at:
        return ContextMissing(query=query, status="error")
    return SiemCoverage(query=query, as_of=run.finished_at, checked_windows=len(windows), expected_windows=expected,
                    events=total if windows else None,
                    decision="none" if not windows else "complete" if len(windows) == expected else "partial")
