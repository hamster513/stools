from itertools import batched
from pathlib import PurePosixPath
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.db.models import AppUser
from api.deps import get_current_user
from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.core.external_reports import MAX_UPLOAD, ReportError
from api.modules.assets.external_scan_models import ExternalScanImport as ScanImport
from api.modules.assets.models import AssetExternalDomain as Domain
from api.modules.assets.services import external_collection as collection
from api.modules.assets.services.external_domains import (
    domain_addresses,
    inventory_details,
    sync_status,
)
from api.modules.radar.external_domains import Filters, external_domain_rows
from api.platform.export import Column, export_response
from api.platform.radar_bundle.runtime import radar_db

router = APIRouter(prefix='/external-domains', tags=['radar'])
Database = Annotated[Session, Depends(radar_db)]
DomainFilters = Annotated[Filters, Depends()]


@router.get('')
def domains(db: Database, filters: DomainFilters,
            offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    rows, facets = external_domain_rows(db, filters)
    page = rows[offset:offset + limit]
    details = inventory_details(db, [row['name'] for row in page], include_sources=True)
    return {'total': len(rows), 'facets': facets, 'sync': None if db.info.get('radar_package') else sync_status(db),
            'items': [{**details[row['name']], **row} for row in page]}


EXPORT_COLUMNS = (Column('name', 'Домен'), Column('addresses', 'IP-адреса'),
                  Column('scan_state', 'Состояние сканирования'), Column('last_scanned_at', 'Последнее сканирование'),
                  Column('technologies', 'Технологии и версии'), Column('tls', 'Состояние TLS'),
                  Column('not_after', 'Окончание сертификата'), Column('issues', 'Требует внимания'))


@router.get('/export')
def export_domains(db: Database, filters: DomainFilters, format: str = 'csv'):
    rows, _ = external_domain_rows(db, filters)

    def entries():
        for batch in batched(rows, 200):
            addresses = domain_addresses(db, [row['name'] for row in batch])
            for row in batch:
                technologies = [' '.join([item['name'], ', '.join(item['versions'])]).strip()
                                for item in row['technologies']]
                yield {**row, 'addresses': ', '.join(addresses.get(row['name'], ())),
                       'technologies': ', '.join(technologies), 'issues': ', '.join(row['issues']),
                       'tls': row['tls']['state'], 'not_after': row['tls']['not_after']}

    return export_response(format, EXPORT_COLUMNS, entries(), module='radar', name='external-domains')


@router.get('/collection')
def collection_status(db: Database):
    rows = db.scalars(select(ScanImport).order_by(ScanImport.id.desc()).limit(10))
    return {'domains': db.scalar(select(func.count()).select_from(Domain)),
            'scanner_available': not db.info.get('radar_package') and all((collection.ROOT / name).is_file() for name in collection.FILES),
            'imports': [{'id': row.id, 'filename': row.filename, 'imported_at': row.imported_at,
                         'imported_by': row.imported_by, 'bundle_id': row.bundle_id} for row in rows]}


@router.post('/collection/prepare')
def prepare_collection(db: Database, user: Annotated[AppUser, Depends(get_current_user)]):
    try:
        bundle_id, data = collection.prepare(db, user.login)
    except ReportError as exc:
        raise HTTPException(422, str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(503, 'Комплект сканера отсутствует в образе API') from None
    return Response(data, media_type='application/zip', headers={
        'Content-Disposition': f'attachment; filename="external-domains-{bundle_id}.zip"', 'Cache-Control': 'no-store'})


@router.post('/collection/import')
def import_collection(file: UploadFile, db: Database, user: Annotated[AppUser, Depends(get_current_user)]):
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


@router.get('/{name}/latest')
def domain_latest(name: str, db: Database):
    return collection.latest_reports(db, fqdn(name.strip()))


@router.get('/{name}/reports')
def domain_reports(name: str, db: Database, offset: int = Query(0, ge=0)):
    return collection.history(db, fqdn(name.strip()), offset)
