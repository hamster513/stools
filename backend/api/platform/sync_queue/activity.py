"""Actual occupancy of the shared queue and an estimate for each scheduled start."""
import datetime as dt
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, aliased

from api.platform.scheduler import PlatformSchedule, calendar_starts, next_occurrence
from api.platform.services.access import Access, allows

from .catalog import targets
from .models import SyncStep

SAMPLE_DAYS = 30


def visible_steps(access: Access):
    """Match history visibility: every module represented in a run must be readable."""
    modules = [module for module in access if allows(access, module, "read")]
    sibling = aliased(SyncStep)
    hidden = select(sibling.id).where(sibling.run_id == SyncStep.run_id, sibling.module.not_in(modules))
    return SyncStep.module.in_(modules) & ~hidden.exists()


def runtimes(db: Session, access: Access, now: dt.datetime) -> dict[str, dict[str, Any]]:
    step = SyncStep
    seconds = func.extract("epoch", step.finished_at - step.started_at)
    samples = select(
        step.key, seconds.label("seconds"),
        func.first_value(seconds).over(partition_by=step.key, order_by=(step.finished_at.desc(), step.id.desc())).label("last")
    ).where(
        visible_steps(access), step.status == "done", step.job_id.is_not(None),
        step.finished_at.between(now - dt.timedelta(days=SAMPLE_DAYS), now),
        step.finished_at >= step.started_at,
    ).subquery()
    rows = db.execute(select(
        samples.c.key, func.count(), func.percentile_cont(0.5).within_group(samples.c.seconds), func.max(samples.c.last)
    ).group_by(samples.c.key))
    return {key: {"count": count, "median": round(float(median), 1), "last": round(float(last), 1)}
            for key, count, median, last in rows}


def _day(date: dt.date, zone: ZoneInfo) -> dict[str, Any]:
    def local(hour: int) -> dt.datetime:
        return dt.datetime.combine(date, dt.time(hour), zone).astimezone(dt.UTC)
    return {"date": date, "start": local(0), "end": dt.datetime.combine(
        date + dt.timedelta(days=1), dt.time(), zone).astimezone(dt.UTC),
        "ticks": [local(hour) for hour in (0, 6, 12, 18)]}


def _starts(sched: PlatformSchedule, start: dt.datetime, end: dt.datetime, now: dt.datetime, tz: str):
    # A late scheduler tick enqueues the due task once and advances from that tick.
    cursor = max(sched.next_run_at, now)
    if sched.weekdays:
        if start <= cursor < end:
            yield cursor
        after = max(cursor, start - dt.timedelta(microseconds=1))
        if after >= end:
            return
        for at in calendar_starts(after, sched.weekdays, sched.times, tz, (end - after).days + 3):
            if at >= end:
                break
            yield at
        return
    if cursor < start and not sched.window_from:
        stride = dt.timedelta(hours=sched.interval_hours)
        cursor += ((start - cursor) // stride) * stride
    while cursor < end:
        if cursor >= start:
            yield cursor
        cursor = next_occurrence(sched, cursor, tz)


def _mark_collisions(events: list[dict[str, Any]]) -> None:
    furthest = None
    for event in sorted(events, key=lambda e: e["start"]):
        if furthest and (event["start"] == furthest["start"] or event["start"] < (furthest["end"] or furthest["start"])):
            event["conflict"] = furthest["conflict"] = True
        if furthest is None or (event["end"] or event["start"]) >= (furthest["end"] or furthest["start"]):
            furthest = event


def activity(db: Session, access: Access, now: dt.datetime, day: dt.date | None, span: str, tz: str) -> dict[str, Any]:
    zone = ZoneInfo(tz)
    today = now.astimezone(zone).date()
    first = day or today
    if span == "week":
        first -= dt.timedelta(days=first.weekday())
    days = [_day(first + dt.timedelta(days=i), zone) for i in range(7 if span == "week" else 1)]
    start, end = days[0]["start"], days[-1]["end"]
    stats = runtimes(db, access, now)
    step = SyncStep
    actual = []
    if start <= now:
        rows = db.execute(select(step.key, step.title, step.run_id, step.status, step.started_at, step.finished_at).where(
            visible_steps(access), step.job_id.is_not(None), step.started_at < min(end, now + dt.timedelta(microseconds=1)),
            or_(step.finished_at > start, (step.finished_at.is_(None) & (step.status == "running"))),
            step.status.in_(("running", "done", "partial", "failed", "cancelled")),
        ).order_by(step.started_at, step.id))
        actual = [{"key": key, "title": title, "run_id": run, "status": status, "start": began, "end": finished or now}
                  for key, title, run, status, began, finished in rows if (finished or now) >= began]
    planned = []
    if end > now:
        available = {task.key: task.title for task in targets(db) if allows(access, task.module, "read")}
        modules = {key.split("/", 1)[0] for key in available}
        schedules = db.scalars(select(PlatformSchedule).where(
            PlatformSchedule.module.in_(modules), PlatformSchedule.enabled.is_(True), PlatformSchedule.next_run_at < end))
        for sched in schedules:
            key = f"{sched.module}/{sched.kind}/{sched.target_id}"
            if key not in available:
                continue
            estimate = dt.timedelta(seconds=stats[key]["median"]) if key in stats else None
            lookback = max(now, start - (estimate or dt.timedelta()))
            for at in _starts(sched, lookback, end, now, tz):
                finish = at + estimate if estimate is not None else None
                if at < start and (finish is None or finish <= start):
                    continue
                planned.append({"key": key, "title": available[key], "start": at, "end": finish, "conflict": False})
        _mark_collisions(planned)
    return {"today": today, "now": now, "tz": tz, "days": days, "actual": actual, "planned": planned,
            "stats": stats, "sample_days": SAMPLE_DAYS}
