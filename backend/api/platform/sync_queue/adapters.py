"""Reuse module launchers and normalize their job records for the queue."""
import datetime as dt
from dataclasses import dataclass
from typing import Any

from fastapi.encoders import jsonable_encoder
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.jobs import JobCancelled, JobHandle, run_job, start_job

from .catalog import Task
from .models import SyncJob, SyncStep


class SourceUnavailable(ValueError):
    """Saved source configuration cannot currently launch an update."""


@dataclass(frozen=True)
class JobRef:
    model: str
    id: int


@dataclass(frozen=True)
class JobState:
    status: str
    message: str = ""
    finished_at: dt.datetime | None = None
    result: dict[str, Any] | None = None


def job_models() -> dict[str, type[Any]]:
    from api.db.models import Job
    from api.modules.ad.models import AdJob
    from api.modules.assets.models import AssetJob
    from api.modules.attack.models import AttackJob
    from api.modules.ksc.models import KscJob
    from api.modules.siem.logons.models import SiemLogonJob
    from api.modules.siem.monitoring.models import SourceRun
    from api.modules.vm.models import VmJob
    return {model.__tablename__: model for model in (Job, AdJob, KscJob, VmJob, AssetJob, AttackJob, SiemLogonJob, SourceRun, SyncJob)}


def task_model(task: Task) -> type[Any]:
    from api.db.models import Job
    from api.modules.ad.models import AdJob
    from api.modules.assets.models import AssetJob
    from api.modules.attack.models import AttackJob
    from api.modules.ksc.models import KscJob
    from api.modules.siem.logons.models import SiemLogonJob
    from api.modules.siem.monitoring.models import SourceRun
    from api.modules.vm.models import VmJob
    return {"ad": AdJob, "ksc": KscJob, "vm": VmJob, "assets": AssetJob, "attack": AttackJob,
            "siem": {"logons": SiemLogonJob, "sources": SourceRun}.get(task.kind, Job), "platform": SyncJob, "radar": SyncJob}[task.module]


def job_state(db: Session, ref: JobRef) -> JobState:
    model = job_models().get(ref.model)
    row = db.get(model, ref.id, populate_existing=True) if model is not None else None
    if row is None:
        return JobState("failed", "Запись выполнявшейся задачи отсутствует")
    status = row.status
    result = getattr(row, "result", None)
    if status == "done" and isinstance(result, dict):
        if result.get("status") in ("failed", "partial", "cancelled"):
            status = result["status"]
        elif result.get("complete") is False:
            status = "partial"
    message = getattr(row, "error", None) or getattr(row, "message", "") or ""
    if row.kind == "trends_sync" and row.error and isinstance(result, dict) and result.get("summary"):
        message = f"{message}. {result['summary']}"
    return JobState(status, message,
                    getattr(row, "finished_at", None), result)


def start_task(db: Session, task: Task, actor: str, options: dict[str, Any]) -> JobRef | None:
    from api import collector_routes
    from api.platform.scheduler import PlatformSchedule, _handlers

    job_id: int | None
    if task.module == "assets" and task.kind in ("dns", "rt", "inventoryfeed"):
        from api.modules.assets.models import AssetDns, AssetInventoryFeed, AssetRacktables
        source = db.get({"dns": AssetDns, "rt": AssetRacktables, "inventoryfeed": AssetInventoryFeed}[task.kind], task.target_id)
        if source is None or not source.enabled:
            raise SourceUnavailable("Источник отключён или удалён; проверьте настройки подключения")

    if task.module == "radar":
        from api.modules.radar import scanfactory
        from api.modules.radar.nettrace_service import config, evaluate, synchronize
        if task.kind == "scanfactory_sync":
            scanfactory.connection(db)
        elif task.kind not in ("external_domains", "application_refresh"):
            config(db)
        radar_job_id = start_job(db, SyncJob, task.kind, actor)
        def radar_work(session: Session, handle: JobHandle) -> None:
            result: dict[str, Any]
            if task.kind == "application_refresh":
                from api.modules.radar.application_service import refresh
                from api.modules.radar.application_threats import updating
                from api.platform.radar_bundle.runtime import active_package
                if active_package(session):
                    raise SourceUnavailable("Пересчёт недоступен в диагностическом срезе")
                if updating(session):
                    raise SourceUnavailable("Обновление источников ещё не завершено. Повторите после загрузки.")
                handle.stage("matching", message="Сверка приложений с последними наблюдениями и справочниками")
                try:
                    refresh(session)
                except JobCancelled:
                    raise
                except Exception as exc:
                    # The error text is also visible to Radar readers without source permissions.
                    raise RuntimeError("Не удалось обновить анализ внешних приложений") from exc
                # The shared queue is readable without VM or Assets permissions.
                result = {"refreshed": True}
            elif task.kind == "external_domains":
                from api.modules.assets.services.external_domains import synchronize as sync_domains
                result = sync_domains(session, handle)
            elif task.kind == "scanfactory_sync":
                result = scanfactory.synchronize(session, handle)
            elif task.kind == "nettrace_sync":
                result = synchronize(session, handle)
            else:
                result = evaluate(session, task.target_id, handle)
            row = session.get(SyncJob, handle.id)
            assert row is not None
            row.result = jsonable_encoder(result)
            session.commit()
        collector_routes.spawn(lambda: run_job(SyncJob, radar_job_id, radar_work))
        return JobRef(SyncJob.__tablename__, radar_job_id)

    if task.module == "platform":
        platform_job_id = start_job(db, SyncJob, task.kind, actor)
        def work(session: Session, handle: JobHandle) -> None:
            if task.kind == "storage":
                from api.platform.storage_usage.service import measure
                result = measure(session)
            elif task.kind == "assets_read_refresh":
                from api.platform.read_model_jobs import run
                result = run(session, handle)
            else:
                from api.platform import storage_retention
                preview_id = options.get("preview_id")
                if not preview_id:
                    preview_id = storage_retention.preview(session)["preview_id"]  # type: ignore[no-untyped-call]
                result = storage_retention.run(session, preview_id)  # type: ignore[no-untyped-call]
            row = session.get(SyncJob, handle.id)
            assert row is not None
            row.result = jsonable_encoder(result)
            session.commit()
        collector_routes.spawn(lambda: run_job(SyncJob, platform_job_id, work))
        return JobRef(SyncJob.__tablename__, platform_job_id)

    if task.key == "vm/archive_import/0":
        from api.modules.vm.services.archive_batches import start
        job_id = start(db, actor, options["batch_id"], collector_routes.spawn)
        if job_id is None:
            return None
    elif task.key == "vm/trends_pull/0":
        from fastapi import HTTPException

        from api.modules.vm.services.trends.sync import TrendSyncBusy, start_trend_sync
        try:
            job_id = start_trend_sync(db, actor, collector_routes.spawn, **options)
        except TrendSyncBusy:
            return None
        except HTTPException as exc:
            if exc.status_code == 400:
                raise SourceUnavailable(str(exc.detail)) from exc
            raise
    elif task.module == "vm" and task.kind.startswith("ref_"):
        from fastapi import HTTPException

        from api.modules.vm.routers.refs import start_download
        try:
            job_id = start_download(db, actor, collector_routes.spawn, name=task.kind[4:], **options)
        except HTTPException as exc:
            if exc.status_code == 409:
                return None
            raise
    else:
        handler = _handlers.get((task.module, task.kind))
        if handler is None:
            raise ValueError("Обработчик задачи не зарегистрирован")
        # A transient schedule supplies identity without modifying the user's timing settings.
        schedule = PlatformSchedule(module=task.module, kind=task.kind, target_id=task.target_id,
                                    interval_hours=24, enabled=True)
        job_id = handler(db, schedule)
        if not schedule.enabled:
            raise SourceUnavailable("Источник не настроен или отключён; проверьте настройки подключения")
        if job_id is None:
            return None
    assert job_id is not None
    model = task_model(task)
    row = db.get(model, job_id)
    if row is not None and hasattr(row, "started_by"):
        row.started_by = actor
        db.commit()
    return JobRef(model.__tablename__, job_id)


def data_key(task: Task) -> str | None:
    keys = {
        ("ad", "collect"): f"conn:{task.target_id}", ("ksc", "collect"): f"conn:{task.target_id}",
        ("assets", "dns"): f"dns:{task.target_id}", ("assets", "rt"): f"racktables:{task.target_id}",
        ("assets", "inventoryfeed"): f"inventoryfeed:{task.target_id}",
        ("assets", "sync"): "sync", ("vm", "import_vm"): "import", ("vm", "harbor"): "harbor",
        ("siem", "kb_collect"): "kb-connection",
    }
    # Intel imports have queue observations but no matching VM reference row.
    if task.module == "vm" and task.kind in ("ref_news", "ref_sigma", "ref_elastic"):
        return None
    return f"ref:{task.kind[4:]}" if task.module == "vm" and task.kind.startswith("ref_") else keys.get((task.module, task.kind))


def observations(db: Session, tasks: list[Task]) -> dict[str, dt.datetime | None]:
    """One provider call per module even when it has many configured connections."""
    from sqlalchemy import func

    from api.platform.data_status import _PROVIDERS

    keys = [task.key for task in tasks]
    stamps: dict[str, dt.datetime | None] = dict(db.execute(select(SyncStep.key, func.max(SyncStep.checked_at))
                  .where(SyncStep.key.in_(keys), SyncStep.status == "done").group_by(SyncStep.key)).tuples().all())
    for module in {task.module for task in tasks if data_key(task) is not None}:
        provider = _PROVIDERS.get(module)
        if provider is None:
            continue
        try:
            with db.begin_nested():
                values = {item.key: item for item in provider(db)}
        except Exception:  # noqa: BLE001 — failed providers cannot establish fresh data
            for task in tasks:
                if task.module == module:
                    stamps[task.key] = None
            continue
        for task in tasks:
            if task.module != module:
                continue
            provider_key = data_key(task)
            if provider_key is None:
                continue
            item = values.get(provider_key)
            if item is None or item.updated_at is None or item.state == "running":
                stamps[task.key] = None
            elif item.updated_at is not None:
                source = item.updated_at
                if source.tzinfo is None:
                    source = source.replace(tzinfo=dt.UTC)
                previous = stamps.get(task.key)
                if previous is None or source > previous:
                    stamps[task.key] = source
    # A partial/failed refresh may update the provider timestamp without producing a complete source.
    incomplete = db.execute(select(SyncStep.key, func.max(SyncStep.finished_at))
        .where(SyncStep.key.in_(keys), SyncStep.status.in_(("failed", "partial")), SyncStep.job_id.is_not(None))
        .group_by(SyncStep.key)).all()
    for key, failed_at in incomplete:
        if failed_at is not None and stamps.get(key) is not None and stamps[key] <= failed_at:
            stamps[key] = None
    for task in tasks:
        if task.module == "radar" and task.kind not in ("external_domains", "application_refresh"):
            from api.modules.radar.models import NettraceConfig
            row = db.get(NettraceConfig, 1)
            stamps[task.key] = row.synced_at if row and row.enabled and row.latest_snapshot_id and task.kind == "nettrace_sync" else None
    return stamps


def observed_at(db: Session, task: Task) -> dt.datetime | None:
    return observations(db, [task]).get(task.key)
