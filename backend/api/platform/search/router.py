from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.platform.radar_bundle.runtime import CHANGED, active_package, package_session
from api.platform.services.access import allows
from api.rbac import current_access
from api.settings import Settings, get_settings

from .index_query import IndexQuery, IndexResult, search_index
from .models import Entity, SearchRequest, SearchResult
from .service import search

router = APIRouter()


def _package_links(result: SearchResult, package_id: str) -> None:
    """Evidence from a package must never lead to an identically numbered live record."""
    def radar_href(href: str) -> str:
        if href == "/radar" or href.startswith("/radar/"):
            return href + ("&" if "?" in href else "?") + "radar_package=" + package_id
        return ""

    def entity_link(entity: Entity) -> str:
        if entity.id.startswith("radar:"):
            return radar_href(entity.href)
        return "/search?" + urlencode({"view": "graph", "q": entity.title, "entity": entity.id,
                                       "radar_package": package_id})

    for entity in result.matches:
        entity.href = entity_link(entity)
    dossier = result.dossier
    if dossier is None:
        return
    # For the selected entity only show a source link when a package-aware source page exists.
    dossier.entity.href = radar_href(dossier.entity.href)
    rows = [item for section in dossier.sections for item in section.items]
    if dossier.external_access:
        rows.extend(dossier.external_access.nodes)
    for row in rows:
        if row.target:
            row.target.href = entity_link(row.target)
        row.href = radar_href(row.href) or (row.target.href if row.target else "")


@router.post("/api/search", response_model=SearchResult)
def search_entities(
    payload: SearchRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    access: Annotated[dict[str, str], Depends(current_access)],
):
    request.state.audit_summary = "Поиск: локальное досье по доступным источникам"
    readable = allows(access, "radar", "read")
    if payload.radar_package and not readable:
        raise HTTPException(403, "Нет доступа к Радару.")
    package_id = active_package(db) if readable else None
    if payload.radar_package and payload.radar_package != (package_id or "live"):
        raise HTTPException(409, CHANGED)
    if not package_id:
        return search(db, payload, access, settings.data_dir)
    local = None
    if not payload.radar_package:
        local = search(db, payload, {**access, "radar": "deny"}, settings.data_dir)
        if payload.entity_id:
            return local
    with package_session(db, package_id) as reader:
        result = search(reader, payload, access, settings.data_dir / "radar-diagnostics" / package_id)
        _package_links(result, package_id)
    if local is None:
        return result
    if result.matches or result.dossier:
        if not (local.matches or local.dossier or any(group.items for group in local.groups)):
            return result
        local.matching_radar_package = package_id
    return local


@router.post("/api/search/index", response_model=IndexResult)
def search_all_modules(payload: IndexQuery, request: Request, db: Annotated[Session, Depends(get_db)],
                       access: Annotated[dict[str, str], Depends(current_access)]):
    request.state.audit_summary = "Поиск по локальному индексу доступных модулей"
    if allows(access, "radar", "read") and active_package(db):
        access = {**access, "radar": "deny"}
    return search_index(db, payload, access)
