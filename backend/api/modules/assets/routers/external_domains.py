from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.modules.assets.models import AssetExternalDomain as Domain, AssetExternalDomainIp as Address
from api.platform.services.access import Access, allows
from api.platform.sync_queue.models import SyncStep
from api.rbac import current_access

router = APIRouter(tags=['assets'])


@router.get('/external-domains')
def domains(db: Annotated[Session, Depends(get_db)], access: Annotated[Access, Depends(current_access)],
            q: str = Query('', max_length=253), ip: str = Query('', max_length=45),
            offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)):
    matches = []
    if q.strip():
        matches.append(Domain.name.contains(q.strip().lower(), autoescape=True))
    if ip:
        matches.append(Domain.name.in_(select(Address.domain).where(Address.address == ip)))
    total = db.scalar(select(func.count()).select_from(Domain).where(*matches))
    rows = list(db.scalars(select(Domain).where(*matches).order_by(Domain.name).offset(offset).limit(limit)))
    ips = {row.name: [] for row in rows}
    if ips:
        for name, address in db.execute(select(Address.domain, Address.address).where(Address.domain.in_(ips)).order_by(Address.address)):
            ips[name].append(address)
    # Source configuration names belong to Radar; the DNS inventory belongs to Assets.
    radar = allows(access, 'radar', 'read')
    latest = db.scalars(select(SyncStep).where(SyncStep.key == 'radar/external_domains/0').order_by(SyncStep.id.desc()).limit(1)).first()
    return {'total': total, 'sync': {'run_id': latest.run_id, 'status': latest.status} if latest else None,
            'items': [{'name': r.name, 'addresses': ips[r.name], 'dns': r.dns, 'partial': r.partial,
                       'checked_at': r.checked_at, 'verified_at': r.verified_at, 'sources': r.sources if radar else []} for r in rows]}
