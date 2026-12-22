"""Batch HTTP change dates for the same adjacent observations as the shared feed."""
from datetime import datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from api.modules.assets.external_scan_models import ExternalScanImport as ScanImport
from api.modules.assets.external_scan_models import ExternalScanResult as Result
from api.platform.change_analysis.external_domains import changes, report_projection


def recent_changes(db: Session, domains: list[str], since: datetime) -> dict[str, datetime]:
    if not domains:
        return {}
    # Carry exactly one baseline from before the window. Equal timestamps remain
    # incomparable, including when the duplicated timestamp is the baseline.
    ordered = [Result.scanned_at, Result.id]
    stream = [Result.domain, Result.target]
    sequence = select(
        Result.id, Result.scanned_at,
        func.lead(Result.scanned_at).over(partition_by=stream, order_by=ordered).label('next_at'),
        func.lag(Result.id).over(partition_by=stream, order_by=ordered).label('previous_id'),
        func.count().over(partition_by=[*stream, Result.scanned_at]).label('copies'),
    ).where(Result.domain.in_(domains)).subquery()
    stmt = (select(Result.domain, Result.target, Result.scanned_at, Result.data,
                   ScanImport.metadata_json['manifest']['scanner_sha256'], sequence.c.copies)
            .join(ScanImport, ScanImport.id == Result.import_id).join(sequence, sequence.c.id == Result.id)
            .where(or_(sequence.c.next_at >= since,
                       (sequence.c.scanned_at >= since) & sequence.c.previous_id.is_not(None)))
            .order_by(*stream, *ordered))
    changed: dict[str, datetime] = {}
    last = None
    previous = None
    rows = db.execute(stmt.execution_options(yield_per=24))
    try:
        for domain, target, at, report, scanner, copies in rows:
            current = report_projection(domain, report, scanner)[0] if copies == 1 else None
            if last == (domain, target) and previous and current and next(changes(previous, current), None):
                changed[domain] = max(changed.get(domain, at), at)
            previous, last = current, (domain, target)
    finally:
        rows.close()
    return changed
