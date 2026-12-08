"""Version-based KSC CVE evidence, separately attributed from scanner findings."""
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Select
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.deps import get_current_user
from api.modules.vm.routers.list_pages import RowPage
from api.modules.vm.services.software_views import ksc_vuln_counts, ksc_vuln_query, ksc_vuln_rows

router = APIRouter(dependencies=[Depends(get_current_user)])


def _query(q: str = Query("", max_length=200), state: Literal["affected", "unknown"] | None = None,
           asset_id: int | None = Query(None, ge=1)) -> Select[Any]:
    return ksc_vuln_query(q, state, asset_id)


@router.get("/ksc-vulns")
def get_ksc_vulns(query: Select[Any] = Depends(_query), limit: int = Query(100, ge=1, le=200),
                  offset: int = Query(0, ge=0), db: Session = Depends(get_db)) -> dict[str, Any]:
    return {**ksc_vuln_counts(db, query), "items": ksc_vuln_rows(db, query, limit, offset)}


@router.get("/ksc-vulns/rows")
def get_ksc_rows(query: Select[Any] = Depends(_query), limit: int = Query(100, ge=1, le=200),
                 offset: int = Query(0, ge=0), db: Session = Depends(get_db)) -> RowPage:
    return RowPage.from_items(ksc_vuln_rows(db, query, limit + 1, offset), limit)


@router.get("/ksc-vulns/facets")
def get_ksc_counts(query: Select[Any] = Depends(_query), db: Session = Depends(get_db)) -> dict[str, int | bool]:
    return ksc_vuln_counts(db, query)
