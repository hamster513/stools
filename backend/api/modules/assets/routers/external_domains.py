from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.models import AssetExternalDomain as Domain
from api.modules.assets.models import AssetExternalDomainIp as Address
from api.modules.assets.services.external_domains import inventory_details, sync_status

router = APIRouter(tags=['assets'])


@router.get('/external-domains')
def domains(db: Annotated[Session, Depends(get_db)], q: str = Query('', max_length=253),
            ip: str = Query('', max_length=45), domain: str = Query('', max_length=253),
            offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    matches = []
    if domain.strip():
        matches.append(Domain.name == fqdn(domain.strip()))
    if q.strip():
        matches.append(Domain.name.contains(q.strip().lower(), autoescape=True))
    if ip:
        matches.append(Domain.name.in_(select(Address.domain).where(Address.address == ip)))
    total = db.scalar(select(func.count()).select_from(Domain).where(*matches))
    names = list(db.scalars(select(Domain.name).where(*matches).order_by(Domain.name).offset(offset).limit(limit)))
    details = inventory_details(db, names)
    return {'total': total, 'items': [details[name] for name in names], 'sync': sync_status(db)}
