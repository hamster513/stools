"""Bounded IRP projection of the confirmed findings used by the Assets host card."""
from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from api.modules.vm.core.risk import level
from api.modules.vm.risk_models import RiskHostCve
from api.modules.vm.services.settings import load_settings
from api.timeutil import as_aware_utc


class RiskSettingsError(ValueError):
    """Stored settings could not be interpreted by the risk projection."""


def risk_summary(
    db: Session, host_ids: Select[Any], limit: int, covered: bool, scan_at: datetime | None,
) -> tuple[dict[str, object], list[dict[str, object]], bool]:
    try:
        levels = load_settings(db).weights.levels
    except (ValueError, AttributeError) as exc:
        raise RiskSettingsError from exc
    scores = select(RiskHostCve.cve_id, func.max(RiskHostCve.risk).label("risk")).where(
        RiskHostCve.host_id.in_(host_ids),
    ).group_by(RiskHostCve.cve_id).subquery()
    # Window counts see the entire grouped set; the limit only bounds the returned detail.
    rows = db.execute(select(
        scores.c.cve_id, scores.c.risk,
        func.count().over().label("total"),
        func.count().filter(scores.c.risk >= levels.critical).over().label("critical"),
        func.count().filter(scores.c.risk.between(levels.high, levels.critical - 1)).over().label("high"),
    ).order_by(scores.c.risk.desc(), scores.c.cve_id).limit(limit)).all()
    top = rows[0] if rows else None
    empty_count = 0 if covered else None
    summary = {
        "risk": top.risk if top else None, "risk_level": level(top.risk, levels) if top else None,
        "total": top.total if top else empty_count, "critical": top.critical if top else empty_count,
        "high": top.high if top else empty_count, "scanned_at": as_aware_utc(scan_at) if scan_at else None,
    }
    return summary, [{"cve_id": row.cve_id, "risk": row.risk} for row in rows], bool(top and top.total > limit)
