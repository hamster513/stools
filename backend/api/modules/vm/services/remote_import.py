"""Import one dataset from the signed server catalog, never from an upstream URL."""
from __future__ import annotations

import datetime as dt
import json
import tempfile
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from sqlalchemy import delete, text
from sqlalchemy.orm import Session

from api.jobs import JobCancelled, JobHandle
from api.limits import VM_UPLOAD
from api.modules.vm.core.os_lifecycle_archive import MAX_ARCHIVE_BYTES as LIFECYCLE_LIMIT
from api.modules.vm.core.ref_updates import SNAPSHOTS, validate_checkpoint
from api.modules.vm.core.weights import Weights
from api.modules.vm.models import VmRefState
from api.modules.vm.services import ref_updates, remote_settings, remote_transport
from api.modules.vm.sync_models import VmRefSyncState
from api.settings import get_settings

CHAINED = frozenset({"nvd", "ghsa"})
MISMATCH = "Версия или состав пакета не соответствует каталогу сервера обновлений"
SERVER_ONLY = "Для этой загрузки выберите сервер обновлений."
ALL_YEARS = "Сервер обновлений публикует только полный набор лет NVD."


def plan_chain(name: str, entries: list[dict], current: dict | None, mode: str) -> list[dict]:
    """Find a contiguous path, including any bridge across a rotation of full snapshots."""
    def key(checkpoint: Any) -> str:
        validate_checkpoint(name, checkpoint)
        return json.dumps(checkpoint, sort_keys=True)

    latest = key(entries[-1].get("target"))
    full = None
    edges = defaultdict(list)
    for entry in entries:
        target = key(entry.get("target"))
        if entry["mode"] == "full":
            if entry.get("base") is not None:
                raise ValueError(MISMATCH)
            full = entry
        else:
            edges[key(entry.get("base"))].append((target, entry))
    plan = []
    if mode == "full" or (mode == "auto" and current is None):
        if full is None:
            raise ValueError(f"{name}: сервер ещё не опубликовал полный снимок (Full)")
        plan.append(full)
        current = full["target"]
    if current is None:
        raise ValueError(f"{name}: нет исходной версии. Сначала загрузите полный снимок (Full)")
    try:
        start = key(current)
    except ValueError:
        raise ValueError(f"{name}: неизвестна исходная версия. Выберите полную загрузку (Full)") from None
    queue = deque([start])
    previous: dict[str, tuple[str, dict]] = {}
    while queue:
        node = queue.popleft()
        if node == latest:
            steps = []
            while node != start:
                node, entry = previous[node]
                steps.append(entry)
            return [*plan, *reversed(steps)]
        for target, entry in edges[node]:
            if target != start and target not in previous:
                previous[target] = (node, entry)
                queue.append(target)
    raise ValueError(f"{name}: разрыв цепочки обновлений. Загрузите полный снимок (Full)")


def latest_snapshot(entries: list[dict]) -> dict:
    entry = entries[-1]
    if entry["mode"] != "full" or entry.get("base") is not None:
        raise ValueError(MISMATCH)
    return entry


def _full(db: Session, handle: JobHandle, name: str, path: Path, entry: dict) -> None:
    from api.modules.vm.services import bundle, refs

    ref_updates.preflight_bundle(path)
    with tempfile.TemporaryDirectory(prefix="server-full-", dir=path.parent) as tmp:
        handle.stage("extracting", message=path.name)
        files, skipped = bundle.extract(path, Path(tmp), handle)
        if not files or skipped or any(ref != name for ref, _ in files):
            raise ValueError(MISMATCH)
        paths = [file for _, file in files]
        if name == "ghsa":
            from api.modules.vm.services.ghsa_import import load_ghsa
            load_ghsa(db, paths[0], handle, "network", paths[0].name, expected=entry["target"])
            return
        if name == "attack":
            if len(paths) != len(SNAPSHOTS[name]):
                raise ValueError(MISMATCH)
            ref_updates._validate_attack_files(paths)
            refs.current_bundle(db)  # Seeding the built-in bundle can commit.
        # All NVD years (or both CTID files) and the checkpoint publish together.
        # The JobHandle commits progress on a separate connection.
        with Session(db.get_bind()) as catalog, catalog.begin():
            catalog.execute(text("SELECT pg_advisory_xact_lock(730112027)"))
            if name == "nvd":
                from api.modules.vm.services.software import inventory_lock
                inventory_lock(catalog)
                catalog.execute(delete(refs.NVD_T))
                state = catalog.get(VmRefSyncState, name)
                if state:
                    state.baseline_years = {}
            for index, file in enumerate(paths):
                count = refs._load_ref(catalog, handle, name, file, "network", detail=file.name,
                                       append=index > 0, rebuild_software=False, merge_nvd=True)
            if not count:
                raise ValueError(f"{name}: пустой снимок")
            if name == "nvd" and catalog.get(VmRefSyncState, name).checkpoint != entry["target"]:
                raise ValueError(MISMATCH)
            if handle.cancelled():
                raise JobCancelled()
        db.expire_all()


def _snapshot_present(db: Session, name: str) -> bool:
    """An old download marker alone cannot prove local files still exist."""
    state = db.get(VmRefSyncState, name)
    if state is None:
        return False
    checkpoint = state.checkpoint or {}
    if name == "trivy":
        from api.modules.vm.services.trivy_reference import active_database
        active = active_database(get_settings().data_dir)
        return active is not None and active.file_key == checkpoint.get("file")
    if name == "oval":
        from api.modules.vm.services.vendor_bulletins import vendor_revision
        revision = vendor_revision(get_settings().data_dir)
        return bool(revision and checkpoint.get("revision") == revision)
    if name == "os-lifecycle":
        return checkpoint.get("source") == "network"
    loaded = db.get(VmRefState, name)
    return bool(loaded and loaded.records and loaded.source == "network")


def _import_ref(db: Session, handle: JobHandle, name: str, path: Path, entry: dict) -> None:
    if entry["mode"] == "updates":
        ref_updates.apply_update_bundle(db, handle, path, "network",
                                        expected=(name, entry["base"], entry["target"]))
    elif name == "trivy":
        from api.modules.vm.services import trivy_reference
        trivy_reference.upload(db, handle, path, source="network")
    elif name == "oval":
        from api.modules.vm.services import vendor_bulletins
        vendor_bulletins.upload(db, handle, path, source="network")
    elif name == "os-lifecycle":
        from api.modules.vm.services import os_lifecycle_reference
        os_lifecycle_reference.upload(db, handle, path, source="network")
    else:
        _full(db, handle, name, path, entry)


def run_remote_download(db: Session, handle: JobHandle, name: str, weights: Weights, mode: str) -> None:
    handle.stage("downloading", message=f"{name}: проверка версии на сервере обновлений")
    with remote_transport.RemoteClient(db) as client:
        entries = client.entries(name)
        if name in CHAINED:
            state = db.get(VmRefSyncState, name)
            loaded = db.get(VmRefState, name)
            checkpoint = state.checkpoint if state and loaded and loaded.records else None
            if mode == "auto" and checkpoint is None and loaded and loaded.records:
                raise ValueError(f"{name}: неизвестна исходная версия. Выберите полную загрузку (Full)")
            plan = plan_chain(name, entries, checkpoint, mode)
        else:
            entry = latest_snapshot(entries)
            same = mode != "full" and client.is_applied(name, entry) and _snapshot_present(db, name)
            plan = [] if same else [entry]
        limit = LIFECYCLE_LIMIT if name == "os-lifecycle" else VM_UPLOAD
        if any(entry["size"] > limit for entry in plan):
            raise ValueError(f"{name}: пакет превышает лимит размера архива")
        for index, entry in enumerate(plan, 1):
            if handle.cancelled():
                raise JobCancelled()
            handle.stage("downloading", message=f"{name}: {index}/{len(plan)} · {entry['filename']}")
            path = client.download(entry)
            _import_ref(db, handle, name, path, entry)
            path.unlink(missing_ok=True)  # Do not keep a long chain of ZIPs on disk.
        if name in CHAINED or name in SNAPSHOTS:
            ref_updates.rebuild_pending(db, handle, weights, {name})
        if plan:
            client.mark_applied(name, plan[-1])
            if name in {"trivy", "oval", "os-lifecycle"}:
                return  # Keep the importer's per-source result, including partial failures.
        else:
            state = db.get(VmRefSyncState, name)
            state.last_checked_at = dt.datetime.now(dt.UTC)
            state.last_mode = "unchanged"
            db.commit()
        handle.stage("done", message=f"{name}: " + ("обновлений нет" if not plan else f"пакетов загружено: {len(plan)}"))


def run_intel_download(db: Session, handle: JobHandle, name: str, login: str, mode: str = "auto") -> None:
    from api.modules.siem.hunting.intel import MAX_ZIP, import_bundle
    from api.modules.vm.services.trends.news_archive import import_news

    if name not in remote_settings.INTEL or remote_settings.load_remote_settings(db).mode != "server":
        raise ValueError(SERVER_ONLY)
    handle.stage("downloading", message=f"{name}: проверка версии на сервере обновлений")
    with remote_transport.RemoteClient(db) as client:
        entry = latest_snapshot(client.entries(name))
        if mode != "full" and client.is_applied(name, entry):
            handle.stage("done", message=f"{name}: обновлений нет")
            return
        if entry["size"] > MAX_ZIP:
            raise ValueError("Архив превышает 64 МиБ")
        path = client.download(entry)
        if handle.cancelled():
            raise JobCancelled()
        handle.stage("loading", message=entry["filename"])
        importer = import_news if name == "news" else import_bundle
        result = importer(db, path.read_bytes(), login)
        client.mark_applied(name, entry)
        handle.stage("done", message=f"{name}: добавлено {result['added']}, обновлено {result['updated']}")
