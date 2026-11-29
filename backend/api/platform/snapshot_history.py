"""Keep each change and the next chronological comparison in one transaction."""
from sqlalchemy import func, select, update


def refresh_history(db, snapshot_type, scope_column, scope_id, collected_at):
    db.flush()
    next_time = select(func.min(snapshot_type.collected_at)).where(
        scope_column == scope_id, snapshot_type.collected_at > collected_at
    ).correlate(None).scalar_subquery()
    calculate = getattr(func, f"stools_{snapshot_type.__tablename__.split('_')[0]}_history_counts")
    db.execute(update(snapshot_type).where(
        scope_column == scope_id, snapshot_type.collected_at.in_([collected_at, next_time])
    ).values(history_counts=calculate(snapshot_type.id)).execution_options(synchronize_session="fetch"))
