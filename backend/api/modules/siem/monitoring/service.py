"""Фиксированные интервалы сбора, контроль области и возобновление."""

import hashlib
import json
from collections.abc import Callable
from contextlib import nullcontext
from typing import Any, Literal, Self

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, PositiveInt, model_validator
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from api.db.models import AppSetting
from api.jobs import JobCancelled, JobHandle, active_job, fail_job, run_job
from api.modules.siem.monitoring import collector, demo, identity
from api.modules.siem.monitoring.models import SourceCount, SourceRun, SourceWindow
from api.modules.siem.services.kb_settings import KbConnection, load_connection
from api.timeutil import utcnow

Record = dict[str, Any]
KEY = "siem.monitoring.sources"
VERSION = 1


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    asset_ids: list[PositiveInt] = Field(default_factory=list, max_length=100)
    all_sources: bool = False
    hours: int = Field(default=1, ge=1, le=24)
    delay_minutes: int = Field(default=10, ge=0, le=1440)
    window_minutes: Literal[5, 10, 15, 30, 60] = 5

    @model_validator(mode="after")
    def check_scope(self) -> Self:
        if self.all_sources == bool(self.asset_ids):
            raise ValueError("Выберите пилотные активы либо все источники")
        if len(set(self.asset_ids)) != len(self.asset_ids) or any(
            i > 2147483647 for i in self.asset_ids
        ):
            raise ValueError("Проверьте идентификаторы активов")
        return self


def digest(*values: Any) -> str:
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def config(db: Session) -> Config | None:
    row = db.get(AppSetting, KEY, populate_existing=True)
    return Config.model_validate_json(row.value_json) if row else None


def pilot(db: Session, cfg: Config) -> list[Record]:
    cards = identity.targets(db, cfg.asset_ids)
    if len(cards) != len(cfg.asset_ids):
        raise HTTPException(409, "Состав пилота изменился. Обновите список активов")
    return cards


def predicate(cards: list[Record], cfg: Config) -> str:
    try:
        return collector.build_filter(cards, cfg.all_sources)
    except collector.CollectorError as exc:
        raise HTTPException(422, str(exc)) from exc


def save(db: Session, cfg: Config, login: str) -> None:
    predicate(pilot(db, cfg), cfg)
    values = {"value_json": cfg.model_dump_json(), "updated_by": login, "updated_at": utcnow()}
    db.execute(
        insert(AppSetting)
        .values(key=KEY, **values)
        .on_conflict_do_update(index_elements=[AppSetting.key], set_=values)
    )
    db.commit()


def period(cfg: Config) -> tuple[int, int, int]:
    step = cfg.window_minutes * 60
    end = (int(utcnow().timestamp()) - 60 * cfg.delay_minutes) // step * step
    return end - cfg.hours * 3600, end, step


def preview(db: Session, cfg: Config) -> Record:
    cards = pilot(db, cfg)
    conn = load_connection(db)
    note = "Все источники. Проверьте стоимость на пилоте до расширения охвата."
    if cards:
        note = "SIEM не настроена. Показан план без проверки UUID."
        if conn.configured:
            cards, note = identity.enrich_vm(db, cards, conn.host)
    pdql, control = collector.statements(predicate(cards, cfg))
    begin, end, step = period(cfg)
    windows = (end - begin) // step
    return {
        "targets": cards,
        "from_ts": begin,
        "to_ts": end,
        "windows": windows,
        "requests_min": windows * 2,
        "pdql": pdql,
        "control": control,
        "note": note,
    }


def fingerprint(conn: KbConnection, cfg: Config, cards: list[Record]) -> str:
    members = [(c["id"], c["name"], c["fqdn"], c["ip"], sorted(c.get("ips", []))) for c in cards]
    return digest(VERSION, conn.host, conn.api_token, conn.verify_tls, cfg.model_dump(), members)


def start(
    db: Session,
    login: str,
    submit: Callable[[Callable[[], None]], None],
    *,
    demo_mode: bool = False,
    resume_id: int | None = None,
) -> int:
    db.execute(text("SELECT pg_advisory_xact_lock(hashtext('siem_sources'))"))
    if active_job(db, SourceRun, ["sources"]):
        raise HTTPException(409, "Сбор уже выполняется")
    old = None
    if resume_id is not None:
        old = db.get(SourceRun, resume_id, with_for_update=True)
        if not old:
            raise HTTPException(404, "Запуск не найден")
        if old.status not in ("failed", "cancelled"):
            raise HTTPException(409, "Продолжить можно только прерванный сбор")
        demo_mode = old.demo
    conn = None
    if demo_mode:
        cards = demo.TARGETS
        cfg = Config(asset_ids=[c["id"] for c in cards])
        scope = digest("demo", VERSION)
    else:
        conn = load_connection(db)
        if not conn.configured:
            raise HTTPException(400, "Настройте подключение к MaxPatrol SIEM")
        saved = config(db)
        if not saved:
            raise HTTPException(400, "Сначала настройте область сбора")
        cfg = saved
        cards = pilot(db, cfg)
        scope = fingerprint(conn, cfg, cards)
    if old:
        if old.scope != scope or old.version != VERSION:
            raise HTTPException(
                409, "Изменились подключение, область или версия запроса. Начните новый сбор"
            )
        run = old
        run.status, run.cancel_requested, run.error, run.finished_at = "running", False, None, None
        run.started_by = login
    else:
        begin, end, step = period(cfg)
        run = SourceRun(
            kind="sources",
            started_by=login,
            demo=demo_mode,
            scope=scope,
            config=cfg.model_dump(),
            start=begin,
            end=end,
            step=step,
            total=(end - begin) // step,
            targets=cards,
            scope_filter=predicate(cards, cfg),
            version=VERSION,
            note="Демонстрационные данные без обращения к SIEM." if demo_mode else "",
        )
        db.add(run)
    db.commit()
    job_id = run.id
    try:
        submit(
            lambda: run_job(
                SourceRun, job_id, lambda session, handle: process(session, handle, conn)
            )
        )
    except Exception:
        fail_job(db, SourceRun, job_id, "Не удалось запустить сбор")
        raise
    return job_id


def aggregate(row: Record, matcher: identity.Matcher, run: SourceRun, ts: int) -> Record:
    if row["generator"].casefold() in {"correlationengine", "bad", "internal"}:
        kind = "internal"
    elif any(row[k] for k in ("uuid", "host", "ip")):
        kind = "source"
    else:
        kind = "unknown"
    asset, reason = matcher.match(row) if kind == "source" else (None, kind)
    device = digest(kind, row["uuid"] or row["host"] or row["ip"])
    product = digest(kind, row["vendor"], row["product"])
    return dict(
        **row,
        kind=kind,
        match=reason,
        asset_id=None if run.demo else asset,
        ts=ts,
        run_id=run.id,
        device_key=device,
        product_key=product,
        source_key=digest(device, product, row["subsystem"]),
    )


def process(db: Session, handle: JobHandle, conn: KbConnection | None) -> None:
    run = db.get(SourceRun, handle.id)
    assert run is not None and run.total is not None
    previous = run.requests
    client: collector.Collector | None = None

    def check() -> None:
        cancelled = handle.cancelled()
        db.commit()
        if cancelled:
            raise JobCancelled()

    try:
        done = set(
            db.scalars(
                select(SourceWindow.ts).where(SourceWindow.run_id == run.id).limit(run.total)
            )
        )
        check()
        if conn is not None:
            conn = conn.unsealed()
            if run.targets and not done:
                run.targets, run.note = identity.enrich_vm(db, run.targets, conn.host)
                run.scope_filter = collector.build_filter(run.targets, False)
        matcher = identity.Matcher(
            identity.inventory(db) if run.config["all_sources"] else run.targets
        )
        run.stage = "collect"
        handle.tick(len(done), "Подготовка сбора")
        db.commit()
        with nullcontext() if conn is None else collector.make_client(conn) as http:
            if conn is not None and http is not None:
                client = collector.Collector(conn, http, check)
            for i, ts in enumerate(range(run.start, run.end, run.step)):
                if ts in done:
                    continue
                check()
                if run.demo:
                    rows = list(demo.sample(i, ts, run.step))
                elif client is not None:
                    rows = client.collect(ts, ts + run.step, run.scope_filter)
                else:
                    raise collector.CollectorError("transport", "Нет соединения с SIEM")
                run.requests = previous + (client.requests if client else 0)
                data = [aggregate(row, matcher, run, ts) for row in rows]
                if data:
                    db.execute(insert(SourceCount), data)
                db.add(SourceWindow(run_id=run.id, ts=ts, events=sum(row["count"] for row in rows)))
                done.add(ts)
                # Окно, все его группы и прогресс фиксируются одной транзакцией.
                handle.tick(len(done), f"Проверено окон {len(done)} из {run.total}")
    except Exception as exc:
        db.rollback()
        if client:
            run.requests = previous + client.requests
            db.commit()
        if isinstance(exc, (JobCancelled, collector.CollectorError)):
            raise
        raise RuntimeError(
            "Не удалось собрать агрегаты. Проверьте подключение и доступность БД"
        ) from None
