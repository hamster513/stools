from pathlib import PurePosixPath
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.db.models import AppUser
from api.deps import get_current_user
from api.modules.assets.core.external_reports import MAX_UPLOAD, ReportError
from api.modules.assets.external_scan_models import ExternalScanImport as ScanImport
from api.modules.assets.external_scan_models import ExternalScanResult as ScanResult
from api.modules.assets.models import AssetExternalDomain as Domain
from api.modules.assets.models import AssetExternalDomainIp as Address
from api.modules.assets.services import external_collection as collection
from api.platform.services.access import Access, allows
from api.platform.sync_queue.models import SyncStep
from api.rbac import current_access

router = APIRouter(tags=['assets'])


@router.get('/external-domains')
def domains(db: Annotated[Session, Depends(get_db)], access: Annotated[Access, Depends(current_access)],
            q: str = Query('', max_length=253), ip: str = Query('', max_length=45),
            domain: str = Query('', max_length=253),
            offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    names = select(Domain.name).union(select(ScanResult.domain.label("name"))).subquery()
    matches = []
    if domain.strip():
        matches.append(names.c.name == domain.strip().lower().rstrip('.'))
    if q.strip():
        matches.append(names.c.name.contains(q.strip().lower(), autoescape=True))
    if ip:
        matches.append(names.c.name.in_(select(Address.domain).where(Address.address == ip)))
    total = db.scalar(select(func.count()).select_from(names).where(*matches))
    page_names = list(db.scalars(select(names.c.name).where(*matches).order_by(names.c.name).offset(offset).limit(limit)))
    rows = list(db.scalars(select(Domain).where(Domain.name.in_(page_names))))
    by_name = {r.name: r for r in rows}
    scans = collection.latest(db, page_names)
    ips = {row.name: [] for row in rows}
    if ips:
        for name, address in db.execute(select(Address.domain, Address.address).where(Address.domain.in_(ips)).order_by(Address.address)):
            ips[name].append(address)
    # Source configuration names belong to Radar; the DNS inventory belongs to Assets.
    radar = allows(access, 'radar', 'read')
    latest = db.scalars(select(SyncStep).where(SyncStep.key == 'radar/external_domains/0').order_by(SyncStep.id.desc()).limit(1)).first()
    return {'total': total, 'sync': {'run_id': latest.run_id, 'status': latest.status} if latest else None,
            'items': [{'name': name, 'addresses': ips.get(name, []),
                       'dns': by_name[name].dns if name in by_name else {'zone': None, 'records': {}, 'errors': []},
                       'partial': by_name[name].partial if name in by_name else False,
                       'checked_at': by_name[name].checked_at if name in by_name else None,
                       'verified_at': by_name[name].verified_at if name in by_name else None,
                       'sources': by_name[name].sources if radar and name in by_name else [],
                       'dns_current': name in by_name, 'scans': scans.get(name, [])} for name in page_names]}


@router.get('/external-domains/collection')
def collection_status(db: Session = Depends(get_db)):
    rows = db.scalars(select(ScanImport).order_by(ScanImport.id.desc()).limit(10))
    return {'domains': db.scalar(select(func.count()).select_from(Domain)),
            'scanner_available': all((collection.ROOT / name).is_file() for name in collection.FILES),
            'imports': [{'id': row.id, 'filename': row.filename, 'imported_at': row.imported_at,
                         'imported_by': row.imported_by, 'bundle_id': row.bundle_id} for row in rows]}


@router.post('/external-domains/collection/prepare')
def prepare_collection(db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)):
    try:
        bundle_id, data = collection.prepare(db, user.login)
    except ReportError as exc:
        raise HTTPException(422, str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(503, 'Комплект сканера отсутствует в образе API') from None
    return Response(data, media_type='application/zip', headers={
        'Content-Disposition': f'attachment; filename="external-domains-{bundle_id}.zip"', 'Cache-Control': 'no-store'})


@router.post('/external-domains/collection/import')
def import_collection(file: UploadFile, db: Session = Depends(get_db), user: AppUser = Depends(get_current_user)):
    try:
        name = PurePosixPath((file.filename or '').replace('\\', '/')).name.replace('\x00', '')[:150]
        if not name.lower().endswith('.zip'):
            raise ReportError('Выберите архив отчётов .zip')
        return collection.import_reports(db, file.file.read(MAX_UPLOAD + 1), name, user.login)
    except ReportError as exc:
        # get_db closes and rolls back; keep the loaded user available to audit.
        raise HTTPException(422, str(exc)) from None
    finally:
        file.file.close()


@router.get('/external-domains/{name}/reports')
def domain_reports(name: str, offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return collection.history(db, name, offset)
