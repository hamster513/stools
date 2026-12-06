"""Запуск недельного замера VM из очереди синхронизаций."""

from sqlalchemy.orm import Session

from api.modules.vm.models import VmJob
from api.modules.vm.services.jobs import JobHandle, fail_job, run_job, start_job
from api.modules.vm.services.weekly_stats import measure_week
from api.platform.sync_jobs import Submit


def _measure(db: Session, handle: JobHandle) -> None:
    result = measure_week(db)
    job = db.get(VmJob, handle.id)
    assert job is not None
    job.result = {"week_start": result["week_start"], "saved": result["saved"]}
    job.message = "Недельный замер сохранён" if result["saved"] else "Обновление недельного замера пропущено"
    db.commit()


def start_weekly_stats(db: Session, started_by: str, submit: Submit) -> int:
    job_id = start_job(db, "weekly_stats", started_by)
    try:
        submit(lambda: run_job(job_id, _measure))
    except Exception:
        fail_job(db, job_id, "Не удалось запустить недельный замер VM")
        raise
    return job_id
