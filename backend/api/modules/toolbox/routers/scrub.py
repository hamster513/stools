"""Очистка файлов (спека §3, §7): задания, предпросмотр находок, применение, скачивание, обратный перевод.

Платформа пускает GET всем ролям, поэтому всё, что показывает настоящие значения целиком (контексты,
файлы, обратный перевод), закрыто от аудитора явной проверкой здесь. Сводки журнала действий — номера
и счётчики, без имён файлов и значений.
"""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import FileResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from api.db.base import get_db, get_sessionmaker
from api.db.models import AppUser
from api.deps import get_current_user
from api.jobs import make_jobs_router, run_job
from api.modules.toolbox.models import ToolboxJob
from api.modules.toolbox.services import scrub
from api.platform.export import Column, export_response
from api.platform.services.access import Access, allows
from api.rbac import current_access
from api.settings import Settings, get_settings

router = APIRouter(prefix="/scrub", tags=["toolbox"])
router.include_router(make_jobs_router(ToolboxJob, "toolbox"))

MEDIA = {"report": "text/plain; charset=utf-8", "mapping": "text/csv; charset=utf-8"}


def require_analyst(access: Access) -> None:
    if not allows(access, "toolbox", "write"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="нет доступа: toolbox, нужен уровень аналитик")


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, scrub.TooLarge):
        return HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc))
    if isinstance(exc, scrub.ScrubError):
        return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc))
    if isinstance(exc, scrub.JobBusy):
        return HTTPException(status.HTTP_409_CONFLICT, detail=str(exc))
    if isinstance(exc, scrub.FilesGone):
        return HTTPException(status.HTTP_410_GONE, detail=str(exc))
    if isinstance(exc, LookupError):
        return HTTPException(status.HTTP_404_NOT_FOUND, detail=str(exc))
    raise exc


class JobStarted(BaseModel):
    job_id: int


class JobInfo(BaseModel):
    id: int
    input_name: str
    input_size: int
    input_kind: str
    files_deleted: bool
    result_name: str
    stats: dict[str, Any]
    users_from_ad: bool


class FindingView(BaseModel):
    id: int
    kind: str
    value: str
    alias: str
    count: int
    contexts: list[str]
    first_file: str
    checked: bool
    auto: bool
    stored: bool


class GroupView(BaseModel):
    kind: str
    total: int
    checked: int


class FindingsPage(BaseModel):
    groups: list[GroupView]
    items: list[FindingView]
    total: int


class FindingsPatch(BaseModel):
    profile: Literal["network", "identity", "all"] | None = None
    checks: dict[int, bool] = Field(default_factory=dict)
    aliases: dict[int, str] = Field(default_factory=dict)
    words: list[str] = Field(default_factory=list, max_length=100)


class FindingsPatched(BaseModel):
    added: int


class ReverseIn(BaseModel):
    text: str


class ReverseOut(BaseModel):
    text: str
    replaced: int


@router.post("/jobs", response_model=JobStarted, status_code=status.HTTP_202_ACCEPTED)
def create_job(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile | None = File(default=None),
    text: str | None = Form(default=None),
    users_from_ad: bool = Form(default=False),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: AppUser = Depends(get_current_user),
) -> JobStarted:
    try:
        job = scrub.create_job(db, user=user, upload=file, text=text, users_from_ad=users_from_ad, settings=settings)
    except (scrub.ScrubError, LookupError) as exc:
        raise _http(exc) from None
    job_id = job.id
    if job.input_kind == "file":
        background_tasks.add_task(run_job, ToolboxJob, job_id, lambda s, h: scrub.run_scan(s, h, job_id))
    request.state.audit_summary = f"задание очистки #{job_id}: {job.input_kind}, байт {job.input_size}"
    return JobStarted(job_id=job_id)


@router.get("/jobs/{job_id}/info", response_model=JobInfo)
def job_info(job_id: int, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)) -> Any:
    job = db.get(ToolboxJob, job_id)
    if job is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="задание не найдено")
    return JobInfo.model_validate(job, from_attributes=True)


@router.get("/jobs/{job_id}/findings", response_model=FindingsPage)
def list_findings(
    job_id: int,
    kind: str | None = None,
    q: str = "",
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    access: Access = Depends(current_access),
) -> FindingsPage:
    # Контексты — куски исходного текста вокруг значения; аудитору — только сами находки, а значения
    # секретов (пароли, ключи) — и вовсе нет: имена хостов и учёток он читает в снапшотах, пароли — нигде.
    full = allows(access, "toolbox", "write")
    try:
        groups, items, total = scrub.findings_page(db, job_id, kind=kind, q=q, limit=limit, offset=offset,
                                                   secrets_searchable=full)
    except LookupError as exc:
        raise _http(exc) from None
    return FindingsPage(
        groups=[GroupView(**g) for g in groups],
        items=[
            FindingView(id=f.id, kind=f.kind, value=f.value if full or f.kind != "secret" else "", alias=f.alias,
                        count=f.count, contexts=list(f.contexts or []) if full else [], first_file=f.first_file,
                        checked=f.checked, auto=f.auto, stored=f.alias_id is not None)
            for f in items
        ],
        total=total,
    )


#: Подписи видов — как на экране (KIND_LABELS фронтенда); контексты (куски исходного текста) не выгружаются.
KIND_TITLES = {"ip4": "IPv4", "ip6": "IPv6", "mac": "MAC", "domain": "Домены", "host": "Хосты", "user": "Учётные записи",
               "sid": "SID", "secret": "Секреты", "word": "Слова"}

EXPORT_COLUMNS = [
    Column("kind", "Вид"), Column("value", "Значение"), Column("alias", "Псевдоним"), Column("count", "Вхождений"),
    Column("first_file", "Файл"), Column("checked", "Включено"),
]


@router.get("/jobs/{job_id}/findings/export")
def export_findings(
    job_id: int,
    request: Request,
    kind: str | None = None,
    q: str = "",
    fmt: str = Query(default="csv", alias="format"),
    db: Session = Depends(get_db),
    access: Access = Depends(current_access),
) -> StreamingResponse:
    """Находки задания под фильтрами предпросмотра — только аналитику: в файле настоящие значения целиком,
    включая секреты. Сводка журнала — до проверки роли, иначе отказ ушёл бы туда со строкой запроса, а в `q` —
    настоящее значение."""
    request.state.audit_summary = f"задание #{job_id}: выгрузка находок"
    require_analyst(access)
    if db.get(ToolboxJob, job_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="задание не найдено")

    def rows() -> Iterator[dict[str, Any]]:
        # CSV читается после выхода из ручки: у потока своя сессия.
        with get_sessionmaker()() as session:
            for f in scrub.finding_rows(session, job_id, kind=kind, q=q):
                yield {"kind": KIND_TITLES.get(f.kind, f.kind), "value": f.value, "alias": f.alias, "count": f.count,
                       "first_file": f.first_file, "checked": "да" if f.checked else "нет"}

    return export_response(fmt, EXPORT_COLUMNS, rows(), module="toolbox", name="findings")


@router.patch("/jobs/{job_id}/findings", response_model=FindingsPatched)
def patch_findings(
    job_id: int, payload: FindingsPatch, request: Request,
    db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user),
) -> FindingsPatched:
    try:
        added = scrub.update_findings(db, job_id, checks=payload.checks, aliases=payload.aliases, words=payload.words,
                                     profile=payload.profile)
    except (scrub.ScrubError, scrub.JobBusy, scrub.FilesGone, LookupError) as exc:
        # Без rollback: он погасил бы и пользователя запроса, которого читает журнал действий;
        # незафиксированную правку откатит закрытие сессии.
        raise _http(exc) from None
    request.state.audit_summary = (
        f"задание #{job_id}: галочек {len(payload.checks)}, псевдонимов {len(payload.aliases)}, "
        f"слов {len(payload.words)}, новых находок {added}, профиль {payload.profile or '—'}"
    )
    return FindingsPatched(added=added)


@router.get("/jobs/{job_id}/pages")
def review_pages(job_id: int, db: Session = Depends(get_db), access: Access = Depends(current_access)) -> FileResponse:
    require_analyst(access)
    try:
        path = scrub.review_pages(db, job_id)
    except LookupError as exc:
        raise _http(exc) from None
    return FileResponse(path, media_type="application/json", headers={"Cache-Control": "no-store"})


@router.post("/jobs/{job_id}/apply", response_model=JobStarted, status_code=status.HTTP_202_ACCEPTED)
def apply_job(
    job_id: int, request: Request, background_tasks: BackgroundTasks, ocr_reviewed: bool = False,
    db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user),
) -> JobStarted:
    try:
        scrub.start_apply(db, job_id, ocr_reviewed=ocr_reviewed)
    except (scrub.JobBusy, LookupError) as exc:
        raise _http(exc) from None
    background_tasks.add_task(run_job, ToolboxJob, job_id, lambda s, h: scrub.run_apply(s, h, job_id))
    request.state.audit_summary = f"задание #{job_id}: применение запущено" + (", OCR проверено вручную" if ocr_reviewed else "")
    return JobStarted(job_id=job_id)


@router.get("/jobs/{job_id}/{which}")
def download(
    job_id: int, which: Literal["result", "report", "mapping"], request: Request,
    db: Session = Depends(get_db), access: Access = Depends(current_access),
) -> FileResponse:
    require_analyst(access)
    try:
        path = scrub.result_file(db, job_id, which)
    except (scrub.FilesGone, LookupError) as exc:
        raise _http(exc) from None
    request.state.audit_summary = f"задание #{job_id}: скачан {which}"
    filename = path.name if which == "result" else f"{job_id}-{path.name}"
    return FileResponse(path, filename=filename, media_type=MEDIA.get(which, "application/octet-stream"))


@router.delete("/jobs/{job_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_job(
    job_id: int, request: Request, db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user),
) -> Response:
    try:
        scrub.delete_job(db, job_id)
    except (scrub.JobBusy, LookupError) as exc:
        raise _http(exc) from None
    request.state.audit_summary = f"задание очистки #{job_id} удалено"
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/reverse", response_model=ReverseOut)
def reverse(
    payload: ReverseIn, request: Request, db: Session = Depends(get_db), access: Access = Depends(current_access),
) -> ReverseOut:
    require_analyst(access)
    try:
        text, replaced = scrub.reverse_text(db, payload.text)
    except scrub.ScrubError as exc:
        raise _http(exc) from None
    request.state.audit_summary = f"обратный перевод: замен {replaced}"
    return ReverseOut(text=text, replaced=replaced)
