"""Обновление сроков поддержки ОС из тех же источников, что и в автономном комплекте."""
from __future__ import annotations

import datetime as dt
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy.orm import Session

from api.modules.assets.services.os_lifecycle_catalog import apply_catalog
from api.modules.vm.core import os_lifecycle_archive as archive
from api.modules.vm.models import VmJob
from api.modules.vm.services.jobs import JobCancelled, JobHandle
from api.modules.vm.services.trivy_reference import ReferenceTransport
from api.modules.vm.sync_models import VmRefSyncState
from api.outbound_proxy import load_proxy
from kbaudit.outbound_http import client_options

NAME = "os-lifecycle"


def _apply(db: Session, handle: JobHandle, catalog: dict[str, Any], source: str) -> dict[str, Any]:
    if handle.cancelled():
        raise JobCancelled()
    result = apply_catalog(db, catalog)
    job = db.get(VmJob, handle.id)
    if job is not None and job.kind == f"ref_{NAME}":
        job.result = result
        job.message = f"Выпусков ОС в справочнике: {result['total']}. Ошибок источников: {len(result['errors'])}"
    if result["status"] == "failed":
        db.commit()  # Сохранить ошибки источников даже при неудаче самой задачи.
        raise ValueError("Не удалось обновить ни один источник сроков поддержки ОС")
    state = db.get(VmRefSyncState, NAME)
    if state is None:
        state = VmRefSyncState(name=NAME)
        db.add(state)
    checked = dt.datetime.fromisoformat(catalog["generated_at"])
    if state.last_checked_at is None or checked >= state.last_checked_at:
        state.last_checked_at = checked
        state.last_mode = "unchanged" if result["status"] == "unchanged" else "snapshot"
    previous = state.checkpoint or {}
    state.checkpoint = {
        "source": source if result["applied"] or not previous.get("source") else previous["source"],
        "imported_at": dt.datetime.now(dt.UTC).isoformat(),
    }
    db.commit()
    return result


def upload(db: Session, handle: JobHandle, path: Path, source: str = "file") -> dict[str, Any]:
    return _apply(db, handle, archive.read_archive(path), source)


def download(db: Session, handle: JobHandle, http_factory: Callable[[], httpx.Client] | None) -> None:
    handle.stage("downloading", message="Проверка источников сроков поддержки ОС")
    with (
        tempfile.TemporaryDirectory(prefix="os-lifecycle-") as directory,
        (http_factory() if http_factory else httpx.Client(
            follow_redirects=False, headers={"User-Agent": "STools-lifecycle/1", "Accept": "text/html,application/json"}, **client_options(load_proxy(db).url_for("updates"))
        )) as client,
    ):
        transport = ReferenceTransport(client, handle, Path(directory))

        def fetch(url: str) -> bytes:
            if handle.cancelled():
                raise JobCancelled()
            if url not in archive.FETCH_URLS:
                raise ValueError("Неизвестный адрес источника сроков поддержки ОС")
            return transport.fetch(url, archive.MAX_SOURCE_BYTES, 60)

        catalog = archive.collect(fetch)
    _apply(db, handle, catalog, "network")
