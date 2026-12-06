import datetime as dt

from api.modules.vm.weekly_models import VmWeeklyStats


def test_reading_weekly_history_requires_vm_and_returns_only_saved_counts(client_as, db_session):
    path = "/api/vm/weekly-stats"
    assert client_as({"assets": "read"}).get(path).status_code == 403
    vm = client_as({"vm": "read"})
    history = vm.get(path)
    assert history.status_code == 200
    assert all(week["counts"] is None for week in history.json()["weeks"])
    assert db_session.query(VmWeeklyStats).count() == 0

    now = dt.datetime.now(dt.UTC)
    monday = now.date() - dt.timedelta(days=now.weekday())
    counts = {"all": {"unique_cves": 1, "findings": 100}}
    db_session.add(VmWeeklyStats(
        week_start=monday, measured_at=now, source_at=now - dt.timedelta(days=5),
        coverage="vm", counts=counts,
    ))
    db_session.commit()
    response = vm.get(path).json()
    assert (dt.date.fromisoformat(response["until"]) - dt.date.fromisoformat(response["since"])).days == 89
    week = response["weeks"][-1]
    assert week["week_start"] == monday.isoformat()
    assert week["counts"]["all"] == counts["all"]
    assert week["coverage"] == "vm"
    assert dt.datetime.fromisoformat(week["source_at"]) < dt.datetime.fromisoformat(week["measured_at"])
    assert all(row["counts"] is None for row in response["weeks"][:-1])
