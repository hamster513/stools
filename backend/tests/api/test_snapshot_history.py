import datetime as dt

import pytest
from sqlalchemy import select

from api.modules.ad.models import AdDomain, AdFinding, AdSnapshot
from api.modules.ad.services import snapshots as ad_history
from api.modules.ksc.models import KscFinding, KscServer, KscSnapshot
from api.modules.ksc.services import snapshots as ksc_history
from api.platform.snapshot_history import refresh_history


@pytest.mark.parametrize("module", ["ad", "ksc"])
def test_backdated_snapshot_refreshes_ties_and_delete_restores_predecessor(db_session, tmp_path, module):
    db = db_session
    if module == "ad":
        parent, snapshot, finding, scope, service = AdDomain(sid="S-1-5-21-42"), AdSnapshot, AdFinding, "domain_id", ad_history
    else:
        parent, snapshot, finding, scope, service = KscServer(name="history"), KscSnapshot, KscFinding, "server_id", ksc_history
    db.add(parent)
    db.flush()
    start = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)

    def add(day, keys):
        row = snapshot(**{scope: parent.id}, source="file", collected_at=start + dt.timedelta(days=day))
        db.add(row)
        db.flush()
        for key in keys:
            db.add(finding(snapshot_id=row.id, key=key, check="check", severity="High", severity_original="High"))
        refresh_history(db, snapshot, getattr(snapshot, scope), parent.id, row.collected_at)
        db.commit()
        return row.id

    def history(row_id):
        return db.scalar(select(snapshot.history_counts).where(snapshot.id == row_id))

    first = add(0, ["a"])
    latest = [add(2, ["b"]), add(2, ["c"])]
    middle = add(1, ["b", "b"])
    assert history(first)["new"] is None
    assert history(middle) == {"previous_id": first, "new": 1, "fixed": 1, "by_severity": {"High": 2}}
    assert [history(i)["previous_id"] for i in latest] == [middle, middle]
    assert [(history(i)["new"], history(i)["fixed"]) for i in latest] == [(0, 0), (1, 2)]
    service.delete_snapshot(db, db.get(snapshot, middle), tmp_path)
    assert [history(i)["previous_id"] for i in latest] == [first, first]
    assert [(history(i)["new"], history(i)["fixed"]) for i in latest] == [(1, 1), (1, 1)]
