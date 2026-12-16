"""Application routes from the External domains inventory and saved nginx configurations."""
from itertools import islice
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.models import AssetExternalDomain
from api.modules.radar.catalog import nginx_catalog
from api.modules.radar.publication_hosts import enrich_host_risk, exact_destination_assets
from api.platform.radar_bundle.domain_walk import domain_paths
from api.platform.radar_bundle.runtime import radar_db
from api.platform.services.access import Access, allows
from api.rbac import current_access

router = APIRouter(tags=['radar'])
MAX_PATHS = 300


def domain_routes(domain, sources, catalog):
    paths, missing = domain_paths(domain, sources, catalog)
    page = list(islice(paths, MAX_PATHS + 1))
    return {'name': domain, 'paths': page[:MAX_PATHS], 'truncated': len(page) > MAX_PATHS,
            'missing_sources': missing}


@router.get('/domains/{name}/applications')
def domain_applications(name: str, db: Annotated[Session, Depends(radar_db)],
                        access: Annotated[Access, Depends(current_access)]):
    normalized = fqdn(name)
    domain = db.get(AssetExternalDomain, normalized) if normalized else None
    if domain is None:
        raise HTTPException(404, 'Домен отсутствует в реестре External domains')
    catalog, _, warnings = nginx_catalog(db, access, stored_only=True)
    result = domain_routes(domain.name, domain.sources, catalog)
    endpoints = {(r['address'], r['owner']) for r in result['paths'] if r['status'] in ('local', 'backend')}
    assets = exact_destination_assets(db, endpoints) if allows(access, 'assets', 'read') else {}
    for row in result['paths']:
        if row['status'] in ('local', 'backend'):
            row['asset_ambiguous'], row['asset'] = assets.get(row['owner'] or row['address'], (False, None))
    if assets:
        enrich_host_risk(db, [asset for _, asset in assets.values() if asset], include_vm=allows(access, 'vm', 'read'), counts=True)
    return {**result, 'warnings': warnings}
