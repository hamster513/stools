"""Saved fleet-wide weekly counts, available with VM read access."""
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.modules.vm.services.weekly_stats import weekly_history

router = APIRouter(tags=["vm"])


@router.get("/weekly-stats")
def weekly_stats(db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    return weekly_history(db)
