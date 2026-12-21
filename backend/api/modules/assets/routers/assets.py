"""Реестр активов: список с фасетами, карточка, ручные поля, объединение, отвязка,
закрепление полей, синхронизация с модулями и её расписание, массовая смена статуса
расхождений (статусы находок платформы)."""
from __future__ import annotations

import datetime as dt
import uuid
from itertools import batched
from typing import Any, Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.jobs import active_job, run_job, start_job
from api.modules.ad.services.summary_cells import CellInfo, CellNotFound, CellUnavailable, cell_info
from api.modules.assets.core.discrepancies import CODES
from api.modules.assets.findings_adapter import MODULE, SCOPE
from api.modules.assets.findings_adapter import reconcile as reconcile_findings
from api.modules.assets.models import AssetJob
from api.modules.assets.services import os_filters, os_lifecycle
from api.modules.assets.services.ad_cells import assets_check
from api.modules.assets.services.assets import (
    ANY_CODE,
    CLUSTER_KINDS,
    CRITICALITY,
    LAPS,
    SOURCES,
    AssetConflict,
    AssetNotFound,
    asset_detail,
    bulk_update,
    delete_assets,
    detach_observation,
    discrepancy_keys,
    list_assets,
    lookup_asset,
    matching_ids,
    merge_assets,
    pin_field,
    update_manual,
)
from api.modules.assets.services.networks import PLACEMENTS
from api.modules.assets.services.sync import (
    SCHEDULE_TARGET_ID,
    sync_job,
    sync_status,
    try_lock_in_transaction,
)
from api.platform.export import Column, export_response
from api.platform.filters import QueryInts, QueryList, multi, multi_int
from api.platform.findings import service as finding_svc
from api.platform.findings.core import STATUSES, RoleRequired, TransitionError
from api.platform.findings.router import ChangeBody
from api.platform.schedule_views import ScheduleIn, ScheduleView, schedule_view
from api.platform.scheduler import PlatformSchedule, delete_schedule, upsert_schedule
from api.rbac import current_access
from api.settings import Settings, get_settings

router = APIRouter(tags=["assets"])

MAX_LIMIT = 500
#: Столько активов можно выбрать «всеми по фильтру» и изменить одним запросом.
MAX_BULK = 50_000
#: Ключей расхождений за один вызов `bulk_change` — как у ручки массовой смены платформы.
DISC_BULK_CHUNK = 5000
TASK_WRITING = "идёт запись результатов задачи — повторите позже"


class JobStarted(BaseModel):
    job_id: int


class AssetPatch(BaseModel):
    """Только ручные поля; не переданное поле не меняется."""

    criticality: Literal["Critical", "High", "Medium", "Low", ""] | None = None
    tags: list[str] | None = Field(default=None, max_length=50)
    note: str | None = Field(default=None, max_length=4000)
    network_id: int | None = None
    network_manual: bool | None = None


class BulkIn(BaseModel):
    """Массовое изменение: теги добавляются и снимаются, не переданная критичность не меняется."""

    ids: list[int] = Field(min_length=1, max_length=MAX_BULK)
    criticality: Literal["Critical", "High", "Medium", "Low", ""] | None = None
    tags_add: list[str] = Field(default_factory=list, max_length=50)
    tags_remove: list[str] = Field(default_factory=list, max_length=50)


class DiscrepancyBulkIn(BaseModel):
    """Смена статуса расхождения кода `code` у отмеченных активов; `change` — как у `/api/findings/bulk`."""

    ids: list[int] = Field(min_length=1, max_length=MAX_BULK)
    code: str = Field(max_length=32)
    change: ChangeBody


class IdsIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=MAX_BULK)


class PinIn(BaseModel):
    field: Literal["name", "fqdn", "domain", "ip", "os"]
    pinned: bool


class MergeIn(BaseModel):
    other_id: int
    preserve_ips: bool = True


def _errors(fn: Any, *args: Any, **kwargs: Any) -> Any:
    try:
        return fn(*args, **kwargs)
    except AssetNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    except AssetConflict as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None


def _check(value: str | frozenset[str] | None, allowed: tuple[str, ...]) -> None:
    for v in sorted({value} if isinstance(value, str) else value or ()):
        if v not in allowed:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"неизвестное значение фильтра «{v}»")


def ad_cell_filter(
    ad_snapshot: int | None = Query(default=None, ge=1, le=2**31 - 1),  # integer базы; больше — ошибка драйвера
    ad_cell: str | None = Query(default=None, max_length=600),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> CellInfo | None:
    """Состав ячейки сводки AD для фильтра (`services.ad_cells`) — зависимость `_filters` и ручек списков:
    FastAPI вызывает её раз на запрос, так что ячейка резолвится однажды. Нет обоих параметров — фильтра
    нет; одного — 422; нет снапшота или ячейки — 404; выгрузка не читается — 409."""
    if ad_snapshot is None and ad_cell is None:
        return None
    if ad_snapshot is None or ad_cell is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail="ad_snapshot и ad_cell задаются вместе")
    try:
        return cell_info(db, settings.data_dir, ad_snapshot, ad_cell)
    except CellNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    except CellUnavailable as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=str(exc)) from None


def _filters(
    q: str | None = None,
    source_has: QueryList = None,
    source_missing: QueryList = None,
    code: QueryList = None,
    network_id: QueryInts = None,
    zone: QueryList = None,
    placement: QueryList = None,
    tag: str | None = None,
    criticality: QueryList = None,
    os: QueryList = None,
    os_type: QueryList = None,
    os_support: QueryList = None,
    os_version_missing: bool = False,
    laps: QueryList = None,
    cluster: QueryList = None,
    inventory_cie_build: QueryList = None,
    inventory_infrastructure_group: QueryList = None,
    inventory_status: QueryList = None,
    inventory_primary_role: QueryList = None,
    inventory_primary_owner: QueryList = None,
    inventory_secondary_owner: QueryList = None,
    inventory_zone: QueryList = None,
    disc_status: QueryList = None,
    assignee: QueryList = None,
    overdue: bool | None = None,
    ad: CellInfo | None = Depends(ad_cell_filter),
) -> dict[str, Any]:
    """Фильтры списка — одни и те же у страницы списка и у выбора «всех по фильтру». `disc_status`
    (коды статусов повтором ключа или через запятую, или `all`), `assignee` (`me`, `none`, логины) и
    `overdue` — про расхождения: актив подходит, если у него есть расхождение под ними (и под `code`,
    если он задан). Фасеты `code, source_has, source_missing, criticality, zone, assignee, network_id` —
    повтором ключа, внутри фасета «или»; `placement` — internal | dmz | external | `-` по группе сети актива; `laps` — yes | no, `cluster` — cluster | role | node по наблюдению AD;
    `ad_snapshot` + `ad_cell` — компьютеры ячейки сводки AD (`services.ad_cells`)."""
    picked = {"source_has": multi(source_has), "source_missing": multi(source_missing), "code": multi(code),
              "zone": multi(zone), "placement": multi(placement), "criticality": multi(criticality), "laps": multi(laps),
              "cluster": multi(cluster), "os_support": multi(os_support)}
    _check(picked["source_has"], SOURCES)
    _check(picked["source_missing"], SOURCES)
    _check(picked["code"], (*CODES, ANY_CODE))
    _check(picked["criticality"], (*CRITICALITY, "none", ""))
    if os and (len(os) > 100 or any(len(value) > 1024 or "\x00" in value for value in os)):
        raise HTTPException(422, "ОС: до 100 значений, до 1024 символов, без NUL")
    picked["os"] = multi(os)
    picked["os_type"] = multi(os_type)
    _check(picked["os_type"], os_filters.TYPES)
    _check(picked["os_support"], os_lifecycle.STATUSES)
    _check(picked["placement"], PLACEMENTS)
    _check(picked["laps"], LAPS)
    _check(picked["cluster"], CLUSTER_KINDS)
    _check(multi(disc_status, commas=True), STATUSES)
    inventory = {key: frozenset(values) for key, values in {
            "inventory_cie_build": inventory_cie_build,
            "inventory_infrastructure_group": inventory_infrastructure_group,
            "inventory_status": inventory_status,
            "inventory_primary_role": inventory_primary_role,
            "inventory_primary_owner": inventory_primary_owner,
            "inventory_secondary_owner": inventory_secondary_owner,
            "inventory_zone": inventory_zone,
        }.items() if values}
    if any(len(values) > 100 or any(len(value) > 512 or "\x00" in value for value in values)
           for values in inventory.values()):
        raise HTTPException(422, "InventoryFeed: до 100 значений на поле, до 512 символов, без NUL")
    return {
        "inventory": inventory, "q": q, **picked, "os_version_missing": os_version_missing,
        "network_id": multi_int(network_id), "tag": tag,
        "disc_status": disc_status, "assignee": assignee, "overdue": overdue,
        "ad_keys": ad.computers if ad is not None else None,
    }


@router.get("/assets")
def get_assets(
    filters: dict[str, Any] = Depends(_filters),
    limit: int = Query(default=200, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
    ad: CellInfo | None = Depends(ad_cell_filter),
    db: Session = Depends(get_db),
    user: AppUser = Depends(get_current_user),
) -> dict[str, Any]:
    from api.modules.assets.services.list_query import start_snapshot
    login = user.login
    start_snapshot(db)
    items, total, facets = list_assets(db, **filters, limit=limit, offset=offset, login=login)
    from api.modules.assets.services.topology import enrich_list
    enrich_list(db, items)
    body = {"total": total, "items": items, "facets": facets if offset == 0 else None}
    if ad is not None and offset == 0:
        body["ad_cell"] = assets_check(db, ad)
    return body


@router.get("/assets/ids")
def get_asset_ids(
    filters: dict[str, Any] = Depends(_filters), db: Session = Depends(get_db), user: AppUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Id всех активов под фильтрами (не больше `MAX_BULK`) — для выбора «всех по фильтру»."""
    from api.modules.assets.services.list_query import start_snapshot
    login = user.login
    start_snapshot(db)
    ids = matching_ids(db, **filters, login=login)
    return {"total": len(ids), "ids": ids[:MAX_BULK]}


#: Подписи источников — как на экране (SOURCE_LABELS фронтенда).
SOURCE_TITLES = {"vm": "VM", "ksc": "KSC", "ad": "AD", "dns": "DNS", "rt": "RT", "siem": "SIEM"}

#: Shared by other Assets exports; the host export streams pages.
EXPORT_ALL = 10**9

EXPORT_COLUMNS = [
    Column("name", "Имя"), Column("ip", "IP"), Column("network", "Сеть"), Column("zone", "Зона"), Column("os", "ОС"),
    Column("sources", "Источники"), Column("last_seen", "Виден"), Column("discrepancies", "Расхождения"),
]

MISSING_VERSION_EXPORT_COLUMNS = [
    Column("asset_id", "ID актива"), Column("host", "FQDN / имя хоста"),
    Column("primary_owner", "Основной владелец (InventoryFeed)"),
    Column("secondary_owner", "Резервный владелец (InventoryFeed)"),
    Column("device_owner", "Владелец устройства (KSC)"), *EXPORT_COLUMNS[1:],
]


@router.get("/assets/export")
def export_assets(
    filters: dict[str, Any] = Depends(_filters),
    fmt: str = Query(default="csv", alias="format"),
    db: Session = Depends(get_db),
    user: AppUser = Depends(get_current_user),
) -> StreamingResponse:
    """Активы под фильтрами списка, в его порядке — тот же отбор (`list_assets`) без страницы."""
    from api.modules.assets.services.list_query import export_items
    items = export_items(db, login=user.login, **filters)
    columns = MISSING_VERSION_EXPORT_COLUMNS if filters.get("os_version_missing") else EXPORT_COLUMNS
    rows = (
        {"asset_id": a["id"], "name": a["name"], "host": a["fqdn"] or a["name"] or a["ip"],
         "primary_owner": a.get("primary_owner"), "secondary_owner": a.get("secondary_owner"),
         "device_owner": a.get("device_owner"), "ip": a["ip"], "network": a["network"]["cidr"] if a["network"] else None,
         "zone": a["network"]["zone"] if a["network"] else None, "os": a["os_label"],
         "sources": ", ".join(SOURCE_TITLES.get(src["source"], src["source"]) for src in a["sources"]),
         "last_seen": dt.datetime.fromisoformat(a["last_seen"]) if a["last_seen"] else None, "discrepancies": a["discrepancy_count"]}
        for a in items
    )
    return export_response(fmt, columns, rows, module="assets", name="assets")


@router.post("/assets/bulk")
def bulk(payload: BulkIn, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> dict[str, int]:
    if payload.criticality is None and not payload.tags_add and not payload.tags_remove:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail="не задано, что менять: критичность или теги")
    updated = bulk_update(db, payload.ids, criticality=payload.criticality, tags_add=payload.tags_add, tags_remove=payload.tags_remove)
    from api.modules.assets.services.read_model import refresh_small
    refresh_small(db)
    db.commit()
    return {"updated": updated}


@router.post("/assets/discrepancies/bulk")
def bulk_discrepancies(
    payload: DiscrepancyBulkIn, request: Request, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user),
    access: dict[str, str] = Depends(current_access),
) -> dict[str, int]:
    """Статус, исполнитель, срок расхождения `code` у отмеченных активов — одним массовым действием
    (`bulk_id`). Ключи — расхождения, которые у этих активов есть сейчас; права — как у
    `/api/findings/bulk` (принять риск — по `risk_accept_role` и уровню в Assets, 403)."""
    _check(payload.code, CODES)
    change = payload.change.to_change()
    what = payload.change.describe()
    try:
        # До первого куска: отказ по правилам не должен оставить смену сделанной наполовину.
        finding_svc.check_change(db, MODULE, change, level=access[MODULE])
    except TransitionError as exc:
        code = status.HTTP_403_FORBIDDEN if isinstance(exc, RoleRequired) else status.HTTP_422_UNPROCESSABLE_CONTENT
        raise HTTPException(code, detail=str(exc)) from None
    keys = discrepancy_keys(db, payload.ids, payload.code)
    bulk_id = uuid.uuid4().hex
    request.state.audit_summary = f"{MODULE}: находок {len(keys)}; {what}; bulk_id {bulk_id}"
    changed = 0
    try:
        for chunk in batched(keys, DISC_BULK_CHUNK):
            changed += finding_svc.bulk_change(db, module=MODULE, scope_id=SCOPE, keys=list(chunk), change=change,
                                               actor=user, level=access[MODULE], bulk_id=bulk_id)
    except TransitionError as exc:
        db.rollback()
        code = status.HTTP_403_FORBIDDEN if isinstance(exc, RoleRequired) else status.HTTP_422_UNPROCESSABLE_CONTENT
        raise HTTPException(code, detail=f"изменено {changed} из {len(keys)}, дальше отказ: {exc}") from None
    request.state.audit_summary = f"{MODULE}: изменено находок {changed} из {len(keys)}; {what}; bulk_id {bulk_id}"
    return {"changed": changed}


@router.get("/assets/merge-suggestions")
def get_merge_suggestions(
    q: str = Query(default="", max_length=255), limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0), db: Session = Depends(get_db),
    _user: AppUser = Depends(get_current_user),
) -> dict[str, Any]:
    from api.modules.assets.services.merge_suggestions import merge_suggestions
    return merge_suggestions(db, q, limit, offset)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: int, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user),
              access: dict[str, str] = Depends(current_access)) -> dict[str, Any]:
    return dict(_errors(asset_detail, db, asset_id, include_vm_risk=access.get("vm", "deny") != "deny"))


@router.patch("/assets/{asset_id}")
def patch_asset(asset_id: int, payload: AssetPatch, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> dict[str, Any]:
    _errors(update_manual, db, asset_id, payload.model_dump(include=payload.model_fields_set))
    from api.modules.assets.services.read_model import refresh_small
    refresh_small(db)
    db.commit()
    if payload.model_fields_set & {"network_id", "network_manual"}:
        reconcile_findings(db, f"сеть актива #{asset_id} изменена вручную")
    return dict(asset_detail(db, asset_id))


class OsSupportIn(BaseModel):
    product: str = Field(min_length=1, max_length=32)
    cycle: str = Field(min_length=1, max_length=64)
    confirmed: bool | None
    covered_until: dt.date | None = None
    program: str | None = Field(default=None, max_length=32)


@router.put("/assets/{asset_id}/os-support")
def verify_os_support(asset_id: int, payload: OsSupportIn, request: Request, db: Session = Depends(get_db),
                      user: AppUser = Depends(get_current_user), access: dict[str, str] = Depends(current_access)) -> dict[str, Any]:
    _errors(os_lifecycle.set_entitlement, db, asset_id, payload.product, payload.cycle, payload.confirmed,
            payload.covered_until, user.login, payload.program)
    decision = {True: "подтверждена", False: "отсутствует", None: "не проверена"}[payload.confirmed]
    request.state.audit_summary = f"Поддержка ОС актива #{asset_id}, {payload.product} {payload.cycle}: {decision}"
    db.commit()
    return dict(asset_detail(db, asset_id, include_vm_risk=access.get("vm", "deny") != "deny"))


@router.post("/assets/bulk-delete")
def bulk_delete(payload: IdsIn, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> dict[str, int]:
    """Удаление вручную: актив с наблюдениями исчезает; если источник его ещё видит — вернётся при синхронизации."""
    _no_running_sync(db)
    deleted = _errors(delete_assets, db, payload.ids)
    from api.modules.assets.services.read_model import refresh_small
    refresh_small(db)
    db.commit()
    return {"deleted": deleted}


@router.delete("/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: int, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> Response:
    _no_running_sync(db)
    if _errors(delete_assets, db, [asset_id]) == 0:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="актив не найден")
    from api.modules.assets.services.read_model import refresh_small
    refresh_small(db)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/assets/{asset_id}/pin")
def pin(asset_id: int, payload: PinIn, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> dict[str, Any]:
    _errors(pin_field, db, asset_id, payload.field, payload.pinned)
    from api.modules.assets.services.read_model import refresh_small
    refresh_small(db)
    db.commit()
    reconcile_findings(db, f"поле актива #{asset_id} закреплено вручную")
    return dict(asset_detail(db, asset_id))


def _no_running_sync(db: Session) -> None:
    """Синхронизация держит индекс активов в памяти и вернула бы наблюдения туда, где их видела.
    Запись результатов DNS или RackTables идёт под той же блокировкой: она берётся до конца запроса."""
    running = active_job(db, AssetJob, ("sync",))
    if running is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"идёт синхронизация #{running.id}, дождитесь её")
    if not try_lock_in_transaction(db):
        raise HTTPException(status.HTTP_409_CONFLICT, detail=TASK_WRITING)


@router.post("/assets/{asset_id}/merge")
def merge(asset_id: int, payload: MergeIn, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)) -> dict[str, Any]:
    _no_running_sync(db)
    _errors(merge_assets, db, asset_id, payload.other_id, user.login, payload.preserve_ips)
    from api.modules.assets.services.read_model import refresh_small
    refresh_small(db)
    db.commit()
    reconcile_findings(db, f"актив #{payload.other_id} объединён с #{asset_id}")
    return dict(asset_detail(db, asset_id))


@router.post("/observations/{observation_id}/detach")
def detach(observation_id: int, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> dict[str, Any]:
    _no_running_sync(db)
    fresh = _errors(detach_observation, db, observation_id)
    from api.modules.assets.services.read_model import refresh_small
    refresh_small(db)
    db.commit()
    reconcile_findings(db, f"наблюдение #{observation_id} отвязано в актив #{fresh.id}")
    return dict(asset_detail(db, fresh.id))


@router.post("/sync", response_model=JobStarted, status_code=status.HTTP_202_ACCEPTED)
def start_sync(background_tasks: BackgroundTasks, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)) -> JobStarted:
    running = active_job(db, AssetJob, ("sync",))
    if running is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=f"идёт синхронизация #{running.id}, дождитесь её")
    job_id = start_job(db, AssetJob, "sync", user.login, message="вручную")
    background_tasks.add_task(run_job, AssetJob, job_id, lambda s, h: sync_job(s, h, "вручную"))
    return JobStarted(job_id=job_id)


def _sync_schedule(db: Session) -> PlatformSchedule | None:
    return db.execute(
        select(PlatformSchedule).where(
            PlatformSchedule.module == "assets", PlatformSchedule.kind == "sync", PlatformSchedule.target_id == SCHEDULE_TARGET_ID,
        )
    ).scalar_one_or_none()


@router.get("/sync/schedule", response_model=ScheduleView | None)
def get_sync_schedule(db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> ScheduleView | None:
    sched = _sync_schedule(db)
    return schedule_view(sched) if sched is not None else None


@router.put("/sync/schedule", response_model=ScheduleView)
def put_sync_schedule(payload: ScheduleIn, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> ScheduleView:
    try:
        sched = upsert_schedule(
            db, module="assets", kind="sync", target_id=SCHEDULE_TARGET_ID, interval_hours=payload.interval_hours,
            window_from=payload.window_from or None, window_to=payload.window_to or None, enabled=payload.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from None
    db.commit()
    return schedule_view(sched)


@router.delete("/sync/schedule", status_code=status.HTTP_204_NO_CONTENT)
def remove_sync_schedule(db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> Response:
    sched = _sync_schedule(db)
    if sched is not None:
        delete_schedule(db, sched.id)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/sync/status")
def get_sync_status(db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> dict[str, Any]:
    return sync_status(db)


@router.get("/lookup")
def lookup(
    source: str,
    key: str = Query(min_length=1, max_length=512),
    server_id: int | None = None,
    db: Session = Depends(get_db),
    _user: AppUser = Depends(get_current_user),
) -> dict[str, int]:
    """Актив хоста модуля по ключу наблюдения: KSC — `server_id:host_id` (или `host_id` и
    `server_id` отдельно), VM — `hostname|ip`, AD — SID компьютера; 404 — не сопоставлен."""
    _check(source, SOURCES)
    if source == "ksc" and server_id is not None:
        key = f"{server_id}:{key}"
    return {"asset_id": _errors(lookup_asset, db, source, key)}


class EndpointIn(BaseModel):
    kind: Literal["vip"]
    address: str = Field(min_length=1, max_length=64)
    target_ip: str = Field(default="", max_length=64)
    target_host_id: int | None = None


class HostLinkIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    note: str = Field(default="", max_length=5000)
    member_ids: list[int] = Field(min_length=2, max_length=50)
    endpoints: list[EndpointIn] = Field(default_factory=list, max_length=100)
    revision: int | None = None


@router.post("/host-links")
def create_host_links(payload: HostLinkIn, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)) -> dict[str, Any]:
    from api.modules.assets.services.topology import save_group
    _no_running_sync(db)
    result = _errors(save_group, db, payload.model_dump(), user.login)
    db.commit()
    return dict(result)


@router.put("/host-links/{group_id}")
def update_host_links(group_id: int, payload: HostLinkIn, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)) -> dict[str, Any]:
    from api.modules.assets.services.topology import save_group
    _no_running_sync(db)
    result = _errors(save_group, db, payload.model_dump(), user.login, group_id)
    db.commit()
    return dict(result)


@router.delete("/host-links/{group_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_host_links(group_id: int, revision: int, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)) -> Response:
    from api.modules.assets.topology_models import HostLinkGroup
    _no_running_sync(db)
    group = db.scalar(select(HostLinkGroup).where(HostLinkGroup.id == group_id).with_for_update())
    if group is None:
        raise HTTPException(404, "Связка не найдена")
    if group.revision != revision:
        raise HTTPException(409, "Связка уже изменена; откройте свежую карточку")
    db.delete(group)
    db.commit()
    return Response(status_code=204)


@router.get("/assets/{asset_id}/nat")
def asset_nat_rules(asset_id: int, offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
                    db: Session = Depends(get_db), access: dict[str, str] = Depends(current_access)) -> dict[str, Any]:
    from api.modules.assets.services.nettrace_nat import asset_nat
    from api.platform.services.access import allows
    if not allows(access, "assets", "read") or not allows(access, "radar", "read"):
        raise HTTPException(403, "Для правил NetTrace нужны права чтения Активов и Радара")
    return asset_nat(db, asset_id, offset, limit)
