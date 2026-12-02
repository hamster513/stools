import datetime as dt

from api.platform.scheduler import PlatformSchedule, next_calendar_run, tick, upsert_schedule
from api.platform.sync_queue.activity import activity
from api.platform.sync_queue.models import SyncRun, SyncStep


def time(stamp):
    return dt.datetime.fromisoformat(stamp).replace(tzinfo=dt.UTC)


def test_separate_daily_slots_enter_queue_while_previous_slot_is_pending(auth_client, db_session):
    url = "/api/settings/schedules/vm/ref_epss/0"
    payload = {"weekdays": [0, 4], "run_times": ["15:00", "03:00", "03:00"], "interval_hours": 24}
    res = auth_client.put(url, json=payload)
    assert res.status_code == 200 and res.json()["run_times"] == ["03:00", "15:00"]
    s = db_session.get(PlatformSchedule, res.json()["id"])
    s.next_run_at = time("2026-12-04T03:00")
    db_session.commit()
    assert auth_client.put(url, json={**payload, "run_times": ["25:10"]}).status_code == 422
    first = tick(db_session, time("2026-12-04T03:00"), tz="UTC")
    assert s.last_run_id in first and s.next_run_at == time("2026-12-04T15:00")
    first_id = s.last_run_id
    assert tick(db_session, time("2026-12-04T03:00"), tz="UTC") == []
    second = tick(db_session, time("2026-12-04T15:00"), tz="UTC")
    assert s.last_run_id in second and s.last_run_id != first_id and s.next_run_at == time("2026-12-07T03:00")
    # Older clients send only the first time when pausing an existing schedule.
    paused = auth_client.put(url, json={"weekdays": [0, 4], "run_time": "03:00", "interval_hours": 24, "enabled": False})
    assert paused.json()["run_times"] == ["03:00", "15:00"]
    assert auth_client.put(url, json={"interval_hours": 7}).json()["run_times"] == []


def test_two_local_times_during_clock_change():
    assert next_calendar_run(time("2026-03-28T22:00"), "6", ["02:30", "04:00"], "Europe/Berlin") == time("2026-03-29T02:00")
    assert next_calendar_run(time("2026-10-25T00:30"), "6", ["02:30", "04:00"], "Europe/Berlin") == time("2026-10-25T03:00")


def test_actual_waiting_statistics_forecast_and_permissions(db_session, client_as):
    now = time("2026-12-03T13:00")
    key = "vm/ref_epss/0"
    def step(status, start, end=None, *, has_job=True, hidden=False):
        run = SyncRun(actor="test", origin="manual", fingerprint="test", status=status, created_at=now - dt.timedelta(days=2))
        db_session.add(run)
        db_session.flush()
        db_session.add(SyncStep(run_id=run.id, key=key, title="EPSS", module="vm", kind="ref_epss", target_id=0,
                                status=status, started_at=time(start), finished_at=time(end) if end else None, job_id=1 if has_job else None))
        if hidden:
            db_session.add(SyncStep(run_id=run.id, key="ad/collect/1", title="other", module="ad", kind="collect", target_id=1))
        return run.id
    first = step("done", "2026-12-02T23:55", "2026-12-03T00:05")
    step("done", "2026-12-03T08:00", "2026-12-03T08:30")
    step("failed", "2026-12-03T09:00", "2026-12-03T09:04")
    step("fresh", "2026-12-03T10:00", "2026-12-03T10:00", has_job=False)
    step("waiting", "2026-12-03T12:15", has_job=False)
    ongoing = step("running", "2026-12-03T12:55")
    step("done", "2026-10-01T04:30", "2026-10-01T05:30")
    secret = step("done", "2026-12-03T07:30", "2026-12-03T07:40", hidden=True)
    for kind in ("ref_epss", "ref_nvd"):
        upsert_schedule(db_session, module="vm", kind=kind, target_id=0, interval_hours=24, enabled=True,
                        window_from=None, window_to=None, weekdays="3", run_times=["15:00", "17:00"], now=now, tz="UTC")
    db_session.commit()
    data = activity(db_session, {"vm": "read"}, now, now.date(), "day", "UTC")
    assert data["stats"] == {key: {"count": 2, "median": 1200, "last": 1800}}
    assert len(data["actual"]) == 4 and data["actual"][0]["run_id"] == first
    assert data["actual"][-1]["run_id"] == ongoing and data["actual"][-1]["end"] == now
    assert all(row["run_id"] != secret for row in data["actual"])
    assert len(data["planned"]) == 4 and all(e["conflict"] for e in data["planned"])
    assert all(e["end"] is None for e in data["planned"] if e["key"].endswith("nvd/0"))
    week = activity(db_session, {"vm": "read"}, now, dt.date(2026, 10, 25), "week", "Europe/Berlin")
    assert len(week["days"]) == 7 and week["days"][-1]["end"] - week["days"][-1]["start"] == dt.timedelta(hours=25)
    client = client_as({"vm": "read"})
    assert client.get("/api/settings/sync-activity?span=day").status_code == 200
    assert secret not in {r["id"] for r in client.get("/api/settings/sync-runs").json()["items"]}
