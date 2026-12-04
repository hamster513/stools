"""Offline inventory upload requires assets:write, independent of SQL settings."""
import hmac
import threading
from pathlib import PurePosixPath

from fastapi import APIRouter, BackgroundTasks, Depends, Form, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.jobs import active_job, run_job, start_job
from api.modules.assets.core.inventory_xlsx import MAX_BYTES, InventoryError, parse
from api.modules.assets.models import AssetJob
from api.modules.assets.services.inventory_xlsx import preview, run_import

router = APIRouter(prefix='/inventory-xlsx', tags=['assets'])
_start_lock = threading.Lock()


def read(file: UploadFile):
    name = PurePosixPath((file.filename or '').replace('\\', '/')).name[:150]
    if not name.lower().endswith('.xlsx'):
        raise HTTPException(422, 'Выберите файл .xlsx')
    data = file.file.read(MAX_BYTES + 1)
    try:
        return parse(data), name
    except InventoryError as exc:
        raise HTTPException(422, str(exc)) from None
    finally:
        file.file.close()


@router.post('/preview')
def inspect(file: UploadFile, offset: int = Query(0, ge=0, le=20_000), state: str = Query('', pattern='^(|new|matched|skipped|ambiguous|error|duplicate)$'),
            db: Session = Depends(get_db), _user: AppUser = Depends(get_current_user)):
    book, _ = read(file)
    return preview(db, book, offset, state)


@router.post('/import', status_code=202)
def upload(file: UploadFile, background_tasks: BackgroundTasks, digest: str = Form(..., min_length=64, max_length=64, pattern="^[0-9a-f]{64}$"),
           db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)):
    book, name = read(file)
    if not hmac.compare_digest(book.digest, digest):
        raise HTTPException(409, 'Файл изменился: повторите предпросмотр')
    with _start_lock:
        if active_job(db, AssetJob, ('inventory_xlsx',)) is not None:
            raise HTTPException(409, 'Импорт XLSX уже выполняется')
        job_id = start_job(db, AssetJob, 'inventory_xlsx', user.login, message=name)
    background_tasks.add_task(run_job, AssetJob, job_id, lambda session, handle: run_import(session, handle, book, name))
    return {'job_id': job_id}
