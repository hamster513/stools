import datetime as dt

import pytest
from sqlalchemy import func, select

from api import collector_routes
from api.modules.vm.models import VmJob
from api.platform.scheduler import tick
from api.platform.sync_queue.models import SyncRun
from api.platform.sync_queue.worker import dispatch

TASK = {"module": "vm", "kind": "weekly_stats", "target_id": 0}
KEY = "vm/weekly_stats/0"
SETTINGS = "/api/settings"


def test_weekly_catalog_and_manual_start_permissions(client_as, db_session):
    def catalog(client):
        return {task["key"]: task for task in client.get(f"{SETTINGS}/sync-tasks").json()["items"]}

    reader = client_as({"vm": "read"})
    writer = client_as({"vm": "write"})
    assert KEY not in catalog(client_as({"assets": "admin"}))
    assert catalog(reader)[KEY]["can_run"] is False
    item = catalog(writer)[KEY]
    assert item["can_run"] is True and item["can_configure"] is False
    assert item["dependencies"] == []
    assert reader.post(f"{SETTINGS}/sync-runs", json={"tasks": [TASK]}).status_code == 403
    assert writer.put(f"{SETTINGS}/schedules/{KEY}", json={"interval_hours": 168}).status_code == 403
    assert db_session.scalar(select(func.count()).select_from(SyncRun)) == 0
    assert db_session.scalar(select(func.count()).select_from(VmJob)) == 0


@pytest.mark.parametrize(("scheduled", "saved"), [(False, True), (True, True), (True, False)],
                         ids=["manual", "weekly", "existing-week-skipped"])
def test_weekly_measurement_runs_once_through_queue(scheduled, saved, auth_client, client_as, db_session, monkeypatch):
    from api.modules.vm.services import weekly_stats_job

    submissions = []
    calls = []
    result = {"week_start": "2026-12-07", "counts": {"all": {"findings": 12}}, "saved": saved}

    def measure(session):
        calls.append(session)
        return result

    monkeypatch.setattr(weekly_stats_job, "measure_week", measure)
    monkeypatch.setattr(collector_routes, "spawn", submissions.append)
    if scheduled:
        response = auth_client.put(f"{SETTINGS}/schedules/{KEY}", json={
            "weekdays": [1], "run_time": "03:30", "interval_hours": 168,
        })
        assert response.status_code == 200
        schedule = response.json()
        due = dt.datetime.fromisoformat(schedule["next_run_at"])
        run_id, = tick(db_session, due, tz=schedule["tz"])
        assert tick(db_session, due, tz=schedule["tz"]) == []
    else:
        writer = client_as({"vm": "write"})
        response = writer.post(f"{SETTINGS}/sync-runs", json={"tasks": [TASK]})
        assert response.status_code == 202
        run_id = response.json()["id"]

    assert submissions == [] and calls == []
    dispatch(db_session)
    (work,) = submissions
    work()
    dispatch(db_session)

    run = auth_client.get(f"{SETTINGS}/sync-runs/{run_id}").json()
    assert run["status"] == "done"
    step, = run["steps"]
    assert step["key"] == KEY and step["result"] == {"week_start": result["week_start"], "saved": saved}
    assert step["message"] == ("Недельный замер сохранён" if saved else "Обновление недельного замера пропущено")
    assert (step["checked_at"] is not None) is saved
    job, = db_session.scalars(select(VmJob))
    assert job.kind == "weekly_stats" and job.started_by == run["actor"]
    assert len(calls) == 1


def test_manual_check_without_vm_data_completes_without_a_measurement(auth_client, db_session, monkeypatch):
    from api.modules.vm.weekly_models import VmWeeklyStats

    monkeypatch.setattr(collector_routes, "spawn", lambda work: work())
    response = auth_client.post(f"{SETTINGS}/sync-runs", json={"tasks": [TASK]})
    assert response.status_code == 202
    dispatch(db_session)
    dispatch(db_session)
    run = auth_client.get(f"{SETTINGS}/sync-runs/{response.json()['id']}").json()
    assert run["status"] == "done"
    step, = run["steps"]
    assert step["result"]["saved"] is False and step["checked_at"] is None
    assert db_session.scalar(select(func.count()).select_from(VmWeeklyStats)) == 0
