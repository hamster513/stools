"""Состояние справочников для обзора: роутер `/api/vm/refs` и сводка свежести данных."""
from __future__ import annotations

import datetime as dt
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.modules.vm.core.refs import REF_NAMES
from api.modules.vm.models import VmJob, VmRefState
from api.modules.vm.services.jobs import active_job
from api.modules.vm.services.refs import URLS
from api.modules.vm.services.trivy_reference import active_database
from api.modules.vm.sync_models import VmRefSyncState
from api.settings import get_settings

TITLES = {
    "epss": "EPSS",
    "nvd": "NVD CVE",
    "exploitdb": "ExploitDB",
    "msf": "Metasploit",
    "attack": "CVE → ATT&CK (CTID)",
    "kev": "CISA KEV",
    "ghsa": "GitHub Advisory Database",
    "trivy": "Trivy",
    "oval": "Бюллетени РЕД ОС и Astra Linux",
    "os-lifecycle": "Сроки поддержки ОС",
}


class LifecycleSource(BaseModel):
    id: str
    source_url: str
    checked_at: dt.datetime | None
    last_success_at: dt.datetime | None
    updated_at: dt.datetime | None
    error: str | None
    count: int


class RefView(BaseModel):
    update_mode: str = "direct"
    name: str
    title: str
    url: str
    loaded_at: dt.datetime | None = None
    source: str | None = None
    records: int | None
    last_error: str | None = None
    detail: str
    #: Старше 30 дней — справочник устарел, обзор это подсвечивает.
    stale: bool
    active_job_id: int | None = None
    update_capability: str = "snapshot"
    update_available: bool = False
    update_reason: str | None = None
    checkpoint: dict[str, Any] | None = None
    last_checked_at: dt.datetime | None = None
    last_mode: str | None = None
    last_counts: dict[str, int] | None = None
    partial_window: dict[str, str] | None = None
    last_period_imported_at: dt.datetime | None = None
    pending_rebuild: bool = False
    lifecycle_sources: list[LifecycleSource] | None = None


def _lifecycle_view(db: Session, sync: VmRefSyncState | None, now: dt.datetime) -> RefView:
    from api.modules.assets.services.os_lifecycle_catalog import catalog_status

    catalog = catalog_status(db)
    sources = [LifecycleSource.model_validate(item) for item in catalog["sources"]]
    latest = max((s.last_success_at for s in sources if s.last_success_at), default=None)
    checkpoint = (sync.checkpoint if sync else None) or {}
    running = active_job(db, ["ref_os-lifecycle", "archive_import"])
    job = db.scalar(select(VmJob).where(VmJob.kind == "ref_os-lifecycle").order_by(VmJob.id.desc()).limit(1))
    error = None
    if job and job.status == "failed" and job.finished_at:
        imported = checkpoint.get("imported_at")
        if not imported or job.finished_at >= dt.datetime.fromisoformat(imported):
            error = job.error
    return RefView(
        name="os-lifecycle", title=TITLES["os-lifecycle"], url="https://endoflife.date/",
        records=catalog["total"], loaded_at=catalog["updated_at"], detail="",
        source=checkpoint.get("source"), update_available=True,
        stale=not sources or any(not s.last_success_at or now - s.last_success_at > dt.timedelta(days=30) for s in sources),
        last_checked_at=latest, last_mode=sync.last_mode if sync else None,
        active_job_id=running.id if running else None, last_error=error, lifecycle_sources=sources,
    )


def ref_views(db: Session) -> list[RefView]:
    states = {s.name: s for s in db.execute(select(VmRefState)).scalars()}
    sync_states = {s.name: s for s in db.scalars(select(VmRefSyncState))}
    now = dt.datetime.now(dt.UTC)
    out = []
    for name in REF_NAMES:
        s = states.get(name)
        sync = sync_states.get(name)
        checkpoint = sync.checkpoint if sync else None
        available = name not in {"nvd", "ghsa"} or checkpoint is not None
        checked = sync.last_checked_at if sync else None
        partial = sync.partial_window if sync else None
        fresh = checked or (s.loaded_at if s and not partial else None)
        if fresh is not None and fresh.tzinfo is None:
            fresh = fresh.replace(tzinfo=dt.UTC)
        # Архив грузит все справочники сразу: его задача видна на каждой карточке.
        running = active_job(db, [f"ref_{name}", "ref_bundle", "archive_import"])
        loaded = s.loaded_at if s else None
        if loaded is not None and loaded.tzinfo is None:
            loaded = loaded.replace(tzinfo=dt.UTC)
        out.append(
            RefView(
                name=name,
                title=TITLES[name],
                url=URLS[name].replace("{year}", "<год>"),
                loaded_at=loaded,
                source=s.source if s else None,
                records=s.records if s else 0,
                detail=s.detail if s else "",
                stale=fresh is None or (now - fresh) > dt.timedelta(days=30),
                update_capability="delta" if name in {"nvd", "ghsa"} else "snapshot",
                update_available=available,
                update_reason=None if available else "Неизвестна версия исходной базы. Повторно загрузите полный исходный архив с метаданными источника",
                checkpoint=checkpoint,
                last_checked_at=checked,
                partial_window=partial,
                last_period_imported_at=(sync.period_import or {}).get("imported_at") if sync else None,
                last_mode=sync.last_mode if sync else None,
                last_counts=sync.last_counts if sync else None,
                pending_rebuild=sync.pending_rebuild if sync else False,
                active_job_id=running.id if running else None,
            )
        )
    # Host scans use this active file even before the first user-initiated import.
    database = active_database(get_settings().data_dir)
    running = active_job(db, ["ref_trivy"])
    last = db.scalar(select(VmJob).where(VmJob.kind == "ref_trivy").order_by(VmJob.id.desc()).limit(1))
    sync = sync_states.get("trivy")
    out.insert(0, RefView(
        name="trivy", title=TITLES["trivy"], url="https://ghcr.io/aquasecurity/trivy-db",
        loaded_at=database.updated if database else None, source=database.source if database else None,
        records=None, detail=f"Формат базы v2 · {database.size / 1024**2:,.0f} МиБ".replace(",", " ") if database else "",
        stale=database is None or now - database.updated > dt.timedelta(days=30),
        update_available=True, active_job_id=running.id if running else None,
        last_checked_at=sync.last_checked_at if sync else None, last_mode=sync.last_mode if sync else None,
        last_error=last.error if last and last.status == "failed" else None,
    ))
    from api.modules.vm.core.vendor_oval_archive import ASTRA_META
    from api.modules.vm.services.vendor_bulletins import catalog_status, vendor_revision

    data_dir = get_settings().data_dir
    oval = catalog_status(data_dir) or {"loaded_at": None, "source": None, "detail": ""}
    sync = sync_states.get("oval")
    if sync and sync.checkpoint and sync.checkpoint.get("revision") == vendor_revision(data_dir):
        oval["source"] = sync.checkpoint["source"]
    running = active_job(db, ["ref_oval"])
    last = db.scalar(select(VmJob).where(VmJob.kind == "ref_oval").order_by(VmJob.id.desc()).limit(1))
    out.insert(1, RefView(
        name="oval", title=TITLES["oval"], url=ASTRA_META, records=None, **oval,
        stale=oval["loaded_at"] is None or now - oval["loaded_at"] > dt.timedelta(days=30),
        update_available=True, active_job_id=running.id if running else None,
        last_checked_at=sync.last_checked_at if sync else None, last_mode=sync.last_mode if sync else None,
        last_error=last.error if last and last.status == "failed" else None,
    ))
    out.insert(2, _lifecycle_view(db, sync_states.get("os-lifecycle"), now))
    from .remote_settings import load_remote_settings
    mode = load_remote_settings(db).mode
    for view in out:
        view.update_mode = mode
    return out
