import httpx
import pytest
from sqlalchemy import select

from api import collector_routes
from api.modules.vm.services.trends import poll
from api.modules.vm.trend_models import VmTrendIngestState, VmTrendPublication
from api.platform.sync_queue import worker
from tests.vm.test_trend_sync import page


@pytest.mark.parametrize("one,two,status", [("succeeded", "succeeded", "done"),
                                            ("succeeded", "failed", "partial"), ("failed", "failed", "failed")])
def test_manual_queue_waits_for_sources_then_delivers_and_reports(auth_client, db_session, monkeypatch, one, two, status):
    settings = {"url": "https://collector.test", "token": "test-key"}
    assert auth_client.put("/api/vm/trends/settings", json=settings).status_code == 200
    requested = []
    completed = set()
    reads = []
    busy_attempts = 0
    available = [{"id": name, "enabled": enabled, "retired": retired} for name, enabled, retired in
                 [("one", True, False), ("two", True, False), ("off", False, False), ("old", True, True)]]

    def collector(req):
        nonlocal busy_attempts
        path = req.url.path.removeprefix("/api/v1/")
        if path == "info":
            result = {"protocol_version": 1, "collector_id": "collector-1", "epoch": "epoch-1",
                      "last_seq": 2 if completed == {"one", "two"} else 0, "scopes": ["data:read", "sources:write"]}
        elif path == "sources":
            result = {"items": available}
        elif path.endswith("/collect"):
            source = path.split("/")[1]
            assert req.method == "POST"
            requested.append(source)
            if source == "two":
                return httpx.Response(409, json={"detail": "collection capacity busy"})
            result = {"job_id": source}
        elif path == "runs":
            assert req.url.params["source_id"] == "two"
            busy_attempts += 1
            result = {"items": [{"id": "two", "source_id": "two", "state": "running", "preview": busy_attempts == 1}]}
        elif path.startswith("jobs/"):
            source = path.split("/")[1]
            if source == "one" and not completed and busy_attempts == 1:
                state = "running"
            else:
                state = one if source == "one" else two
                completed.add(source)
            result = {"source_id": source, "state": state}
        elif path == "changes":
            assert completed == {"one", "two"}
            reads.append(int(req.url.params["after"]))
            result = page()  # A replay on the second run must not count twice.
        else:
            pytest.fail(f"unexpected collector endpoint {path}")
        return httpx.Response(200, json=result)

    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**kw, transport=httpx.MockTransport(collector)))
    monkeypatch.setattr(poll, "sleep", lambda _: None)
    monkeypatch.setattr(collector_routes, "spawn", lambda fn: fn())
    task = {"module": "vm", "kind": "trends_pull", "target_id": 0}
    for expected in [2, 0]:
        run = auth_client.post("/api/settings/sync-runs", json={"tasks": [task]})
        assert run.status_code == 202
        worker.dispatch(db_session)
        worker.dispatch(db_session)
        view = auth_client.get(f"/api/settings/sync-runs/{run.json()['id']}").json()
        step = view["steps"][0]
        assert step["status"] == view["status"] == status, step
        assert "Опрос источников 2/2" in step["message"]
        assert ("Изменений получено 2, из них по публикациям 1" if expected else "У сборщика нет новых данных") in step["message"]
        assert step["result"]["sources"]["failed"] == (one, two).count("failed")
        assert step["result"]["changes"] == expected
        assert step["result"]["publications"] == (expected == 2)
    assert set(requested) == {"one", "two"} and busy_attempts == 3
    assert reads == [0, 2]
    assert db_session.get(VmTrendIngestState, 1).cursor == 2
    assert db_session.scalar(select(VmTrendPublication)).data["external_id"] == "article-1"


def test_read_only_collector_cannot_claim_success_or_start_network_collection():
    from api.modules.vm.services.trends.client import CollectorError

    class ReadOnly:
        def info(self):
            return {"scopes": ["data:read"]}

    with pytest.raises(CollectorError, match="sources:write"):
        poll.poll_enabled(ReadOnly(), None, poll.SourcePoll())


def test_unavailable_collector_is_failed_in_history(auth_client, db_session, monkeypatch):
    settings = {"url": "https://collector.test", "token": "test-key"}
    assert auth_client.put("/api/vm/trends/settings", json=settings).status_code == 200
    real = httpx.Client
    def offline(req):
        raise httpx.ConnectError("unreachable", request=req)
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**kw, transport=httpx.MockTransport(offline)))
    monkeypatch.setattr(collector_routes, "spawn", lambda fn: fn())
    task = {"module": "vm", "kind": "trends_pull", "target_id": 0}
    assert auth_client.post("/api/settings/sync-runs", json={"tasks": [task]}).status_code == 202
    worker.dispatch(db_session)
    worker.dispatch(db_session)
    step = auth_client.get("/api/settings/sync-runs").json()["items"][0]["steps"][0]
    assert step["status"] == "failed" and "недоступен" in step["message"]
    assert "Список источников не получен" in step["message"] and "нет новых данных" not in step["message"]
