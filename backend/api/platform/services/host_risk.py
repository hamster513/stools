"""Current host risk from open VM findings and confirmed end of OS support."""
from collections.abc import Collection
from datetime import date
from decimal import Decimal
from typing import Any

from sqlalchemy import Integer, Select, case, cast, func, literal, select, true
from sqlalchemy.orm import Session

from api.modules.assets.services.os_lifecycle import eol_asset_ids
from api.modules.vm.core.weights import Levels
from api.modules.vm.services.query import asset_open_risk_scores
from api.modules.vm.services.settings import load_settings


def eol_risk_floor(db: Session) -> int:
    """Guaranteed host risk for confirmed EoL, independent of access to VM findings."""
    return load_settings(db).weights.levels.critical


def host_risk_scores(ids: Collection[int] | Select[Any], critical: int, *, include_vm: bool,
                     counts: Levels | None = None, as_of: date | None = None) -> Select[Any]:
    """One row per evidenced asset. The caller must have Assets read access.

    With VM access, base_score is the original highest open CVE score; has_vm
    distinguishes an observed clean host from an asset without a VM link.
    Without VM access, only the EoL floor is visible and no VM data is read.
    """
    unsupported = eol_asset_ids(as_of).subquery()
    eol = select(unsupported.c.asset_id).where(unsupported.c.asset_id.in_(ids)).subquery()
    if not include_vm:
        return select(eol.c.asset_id, literal(critical).label("score"), true().label("eol"))

    vm = asset_open_risk_scores(ids, counts).subquery()
    ended = eol.c.asset_id.is_not(None)
    # PostgreSQL rounds numeric halves upwards for these non-negative scores.
    weighted = cast(func.round(func.coalesce(vm.c.score, 0) * Decimal("1.15")), Integer)
    score = case((ended, func.least(100, func.greatest(critical, weighted))), else_=vm.c.score)
    return (select(func.coalesce(vm.c.asset_id, eol.c.asset_id).label("asset_id"),
                   score.label("score"), ended.label("eol"), vm.c.score.label("base_score"),
                   vm.c.asset_id.is_not(None).label("has_vm"),
                   *([vm.c.total, vm.c.critical, vm.c.high] if counts is not None else []))
            .select_from(vm.join(eol, vm.c.asset_id == eol.c.asset_id, full=True)))
