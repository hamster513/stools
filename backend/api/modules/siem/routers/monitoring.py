"""Контроль поступления событий. Уровни операций определены в api.rbac."""

from typing import Annotated, Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.jobs import cancel_job
from api.modules.siem.monitoring import identity, report, service
from api.modules.siem.monitoring.models import SourceRun
from api.modules.siem.services.kb_settings import load_connection
from api.platform.services.access import access_for, allows

router = APIRouter(prefix="/monitoring", tags=["siem"])
Database = Annotated[Session, Depends(get_db)]
User = Annotated[AppUser, Depends(get_current_user)]


def can_read_assets(db: Database, user: User) -> bool:
    return allows(access_for(db, user.id), "assets", "read")


Access = Annotated[bool, Depends(can_read_assets)]


def check(assets: bool) -> None:
    if not assets:
        raise HTTPException(403, "Требуется доступ к активам")


@router.get("/settings")
def settings(db: Database, assets: Access) -> dict[str, Any]:
    cfg = service.config(db)
    values: dict[str, Any] = (
        cfg.model_dump()
        if cfg
        else {
            "asset_ids": [],
            "all_sources": False,
            "hours": 1,
            "window_minutes": 5,
            "delay_minutes": 10,
        }
    )
    if not assets:
        values["asset_ids"] = []
    return {
        "configured": cfg is not None,
        "connected": load_connection(db).configured,
        "config": values,
        "targets": identity.targets(db, values["asset_ids"]),
    }


@router.get("/assets")
def candidates(db: Database, assets: Access, q: str = Query("", max_length=200)) -> dict[str, Any]:
    check(assets)
    return {"items": identity.candidates(db, q)}


@router.put("/settings")
def save(payload: service.Config, db: Database, user: User, assets: Access) -> dict[str, Any]:
    if not payload.all_sources:
        check(assets)
    service.save(db, payload, user.login)
    return settings(db, assets)


@router.post("/preview")
def preview(payload: service.Config, db: Database, assets: Access) -> dict[str, Any]:
    if not payload.all_sources:
        check(assets)
    return service.preview(db, payload)


@router.post("/run", status_code=202)
def run(background: BackgroundTasks, db: Database, user: User) -> dict[str, Any]:
    return {"job_id": service.start(db, user.login, background.add_task)}


@router.post("/demo", status_code=202)
def demo(background: BackgroundTasks, db: Database, user: User) -> dict[str, Any]:
    return {"job_id": service.start(db, user.login, background.add_task, demo_mode=True)}


@router.post("/runs/{run_id}/resume", status_code=202)
def resume(run_id: int, background: BackgroundTasks, db: Database, user: User) -> dict[str, Any]:
    return {"job_id": service.start(db, user.login, background.add_task, resume_id=run_id)}


@router.post("/runs/{run_id}/cancel")
def cancel(run_id: int, db: Database) -> dict[str, Any]:
    cancel_job(db, SourceRun, run_id)
    return {"job_id": run_id}


@router.get("/runs")
def history(db: Database, assets: Access) -> dict[str, Any]:
    runs = db.scalars(select(SourceRun).order_by(SourceRun.id.desc()).limit(50))
    return {"items": [report.view(run, assets) for run in runs]}


@router.get("/report")
def results(
    db: Database,
    assets: Access,
    run_id: int | None = Query(None, ge=1, le=2147483647),
    q: str = Query("", max_length=200),
    kind: Literal["source", "internal", "unknown"] | None = None,
    asset_id: int | None = Query(None, ge=1, le=2147483647),
    source_key: str | None = Query(None, pattern="^[0-9a-f]{64}$"),
    group_by: Literal["source", "device", "product"] = "source",
    offset: int = Query(0, ge=0, le=2147483647),
    limit: int = Query(50, ge=1, le=200),
) -> dict[str, Any]:
    return report.report(db, assets, run_id, q, kind, asset_id, source_key, group_by, offset, limit)
