from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from api.jobs import cancel_job
from api.modules.assets.models import Asset
from api.modules.siem.monitoring import collector, service
from api.modules.siem.monitoring.models import SourceCount, SourceRun
from api.timeutil import utcnow

URL = "/api/siem/monitoring"


def test_demo_isolated_and_drilldown(auth_client, db_session):
    c = auth_client
    assert c.get(URL + "/report").json()["run"] is None
    r = c.post(URL + "/demo")
    assert r.status_code == 202
    path = URL + "/report?run_id=" + str(r.json()["job_id"])
    data = c.get(path).json()
    run = data["run"]
    assert run["status"] == "done", run["error"]
    assert run["demo"] and run["requests"] == 0 and run["completed"] == 12
    summary = data["summary"]
    assert summary["devices"] == 2 and summary["sources"] == 3 and summary["observed"] == 2
    assert summary["internal"] == 144 and summary["unknown"] == 180
    assert summary["events"] == sum(point["count"] for point in data["series"])
    assert summary["eps"] == summary["events"] / 3600
    assert summary["peak"] == max(p["eps"] for p in data["series"])
    assert [a["name"] for a in data["missing"]] == ["silent-demo"]
    assert all(r["asset_id"] is None for r in data["items"])
    assert c.get(URL + "/report").json()["run"] is None
    assert c.get(path + "&asset_id=1").json()["total"] == 0
    ps = c.get(path + "&q=PoWerShell").json()
    assert ps["total"] == 1 and ps["series"][2]["eps"] == 0
    assert ps["items"][0]["eps"] == 11 * 550 / 3600
    devices = c.get(path + "&kind=source&group_by=device&limit=1").json()
    assert devices["total"] == 2 and len(devices["items"]) == 1
    row = devices["items"][0]
    detail = c.get(path + "&group_by=device&source_key=" + row["key"]).json()
    assert row["peak"] == max(p["eps"] for p in detail["series"])
    assert c.get(path + "&kind=source&group_by=product").json()["total"] == 1
    assert c.get(URL + "/runs").json()["items"][0]["id"] == run["id"]
    assert c.post(URL + "/run").status_code == 400
    assert c.post(URL + f"/runs/{run['id']}/resume").status_code == 409


def test_access_and_preview(client_as, db_session):
    db_session.add(Asset(name="test", fqdn="server.example.invalid", os="Windows Server"))
    db_session.commit()
    admin = client_as({"siem": "admin", "assets": "read"})
    items = admin.get(URL + "/assets?q=server").json()["items"]
    payload = {"asset_ids": [items[0]["id"]]}
    assert admin.put(URL + "/settings", json=payload).status_code == 200
    plan = admin.post(URL + "/preview", json=payload).json()
    assert "server.example.invalid" in plan["pdql"] and plan["requests_min"] == 24
    assert plan["to_ts"] % 300 == 0 and plan["to_ts"] - plan["from_ts"] == 3600
    for bad in [
        {},
        {"asset_ids": [1, 1]},
        {"all_sources": True, **payload},
        {"all_sources": "false"},
    ]:
        assert admin.put(URL + "/settings", json=bad).status_code == 422
    assert admin.post(URL + "/demo").status_code == 202
    reader = client_as({"siem": "read"})
    assert reader.get(URL + "/settings").json()["config"]["asset_ids"] == []
    assert reader.get(URL + "/assets").status_code == 403
    assert reader.get(URL + "/report?asset_id=1").status_code == 403
    run = reader.get(URL + "/runs").json()["items"][0]
    assert run["pdql"] == "" and run["targets"] == []
    assert reader.post(URL + "/demo").status_code == 403
    writer = client_as({"siem": "write"})
    assert writer.post(URL + "/preview", json=payload).status_code == 403
    assert writer.put(URL + "/settings", json=payload).status_code == 403


@pytest.fixture
def live(monkeypatch, db_session):
    conn = SimpleNamespace(
        host="test.invalid", configured=True, api_token="v1", verify_tls=True, unsealed=lambda: conn
    )
    monkeypatch.setattr(service, "load_connection", lambda db: conn)
    monkeypatch.setattr(collector, "make_client", lambda conn: nullcontext(object()))
    calls = []

    class Fake:
        def __init__(self, conn, http, check):
            self.requests = 0

        def collect(self, start, end, predicate):
            assert "test.example.invalid" in predicate
            calls.append(start)
            self.requests += 2
            if len(calls) == 2:
                raise collector.CollectorError("timeout", "Тайм-аут")
            return [
                {
                    "uuid": "",
                    "host": "test.example.invalid",
                    "ip": "",
                    "vendor": "os",
                    "product": "test",
                    "subsystem": "Security",
                    "generator": "agent",
                    "count": 10,
                    "first_ms": start * 1000,
                    "last_ms": end * 1000 - 1,
                }
            ]

    monkeypatch.setattr(collector, "Collector", Fake)
    a = Asset(name="test", fqdn="test.example.invalid", last_seen=utcnow())
    db_session.add(a)
    db_session.commit()
    service.save(db_session, service.Config(asset_ids=[a.id], window_minutes=30), "test")
    return calls, conn, a.id


def test_missing_transport_never_generates_demo(auth_client, live, monkeypatch):
    monkeypatch.setattr(collector, "make_client", lambda conn: nullcontext())
    job_id = auth_client.post(URL + "/run").json()["job_id"]
    result = auth_client.get(URL + f"/report?run_id={job_id}").json()
    assert result["run"]["status"] == "failed"
    assert result["run"]["completed"] == 0 and result["items"] == []


def test_partial_resume_and_repeat(auth_client, live, db_session):
    calls, conn, aid = live
    c = auth_client
    job_id = c.post(URL + "/run").json()["job_id"]
    path = URL + f"/report?run_id={job_id}"
    partial = c.get(path).json()
    assert partial["run"]["error"] == "Тайм-аут"
    assert partial["series"][1]["eps"] is None and partial["summary"]["eps"] is None
    assert partial["missing"] == [] and partial["run"]["requests"] == 4
    resume = URL + f"/runs/{job_id}/resume"
    conn.api_token = "v2"
    assert c.post(resume).status_code == 409
    conn.api_token = "v1"
    assert c.post(resume).status_code == 202
    assert calls[0] != calls[1] == calls[2]
    full = c.get(path + f"&asset_id={aid}").json()
    assert full["run"]["status"] == "done" and full["run"]["requests"] == 6
    assert full["summary"]["events"] == 20 and full["items"][0]["asset_id"] == aid
    assert c.post(URL + "/run").status_code == 202
    assert c.get(URL + "/report").json()["summary"]["events"] == 20
    assert (
        db_session.scalar(
            select(func.count()).select_from(SourceCount).where(SourceCount.run_id == job_id)
        )
        == 2
    )


def test_scheduled_collection_uses_the_same_job_and_scope(live, db_session, monkeypatch):
    from api import collector_routes
    from api.platform.sync_queue import adapters, catalog

    pending = []
    monkeypatch.setattr(collector_routes, "spawn", pending.append)
    task = catalog.resolve(db_session, "siem/sources/0")
    assert catalog.is_queueable(task.module, task.kind)
    ref = adapters.start_task(db_session, task, "scheduler", {})
    assert ref.model == SourceRun.__tablename__
    assert adapters.job_state(db_session, ref).status == "running"
    assert adapters.start_task(db_session, task, "scheduler", {}) is None
    pending[0]()
    assert adapters.job_state(db_session, ref).status == "failed"
    assert len(live[0]) == 2


def test_cancel_before_worker_and_restart(live, db_session):
    pending = []
    job_id = service.start(db_session, "test", pending.append)
    cancel_job(db_session, SourceRun, job_id)
    pending[0]()
    assert not live[0]
    assert db_session.get(SourceRun, job_id, populate_existing=True).status == "cancelled"
    service.start(db_session, "test", pending.append, resume_id=job_id)
    pending[1]()
    assert len(live[0]) == 2
