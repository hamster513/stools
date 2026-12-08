"""One OS lifecycle dataset for the connected server, offline kit and shared queue."""
import datetime as dt
import importlib
import json
from pathlib import Path

import httpx

from api.modules.vm.core import os_lifecycle_archive as archive
from api.modules.vm.routers import refs as router
from api.modules.vm.services import refs
from tests.vm.test_archive_batches import URL as BATCHES
from tests.vm.test_archive_batches import run, upload

BASE = "/api/vm/refs/os-lifecycle"
KIT = Path(__file__).resolve().parents[3] / "frontend/public/offline"
DEBIAN = json.dumps({
    "schema_version": "1.2.1",
    "result": {
        "name": "debian", "category": "os",
        "labels": {"eoas": "Debian Security Support", "eol": "Debian LTS", "eoes": "ELTS"},
        "releases": [{"name": "12", "releaseDate": "2023-06-10", "eoasFrom": "2026-07-11",
                      "eolFrom": "2028-06-30", "isEol": False, "eoesFrom": "2033-06-30", "isEoes": False}],
    },
}).encode()


def card(client):
    return next(row for row in client.get("/api/vm/refs").json() if row["name"] == "os-lifecycle")


def test_network_update_keeps_prior_dates_and_exposes_each_failed_source(auth_client, monkeypatch):
    upstream = {archive.SOURCES["debian"]: DEBIAN}
    requests = []

    def respond(request):
        requests.append(str(request.url))
        body = upstream.get(str(request.url))
        return httpx.Response(200, content=body) if body else httpx.Response(503)

    def from_sources(db, handle, name, weights, years, mode):
        refs.run_ref_download(db, handle, name, weights, years, mode=mode,
                              http_factory=lambda: httpx.Client(transport=httpx.MockTransport(respond)))

    monkeypatch.setattr(router, "run_ref_download", from_sources)

    def update():
        response = auth_client.post(BASE + "/download", json={"mode": "auto"})
        assert response.status_code == 202
        return auth_client.get(f"/api/vm/jobs/{response.json()['job_id']}").json()

    assert update()["status"] == "done"
    row = card(auth_client)
    assert row["records"] == 1 and row["source"] == "network" and not row["pending_rebuild"]
    debian = next(item for item in row["lifecycle_sources"] if item["id"] == "debian")
    assert debian["last_success_at"] and not debian["error"] and debian["count"] == 1
    assert all(item["error"] for item in row["lifecycle_sources"] if item["id"] != "debian")
    upstream.clear()
    assert update()["status"] == "failed"
    row = card(auth_client)
    assert row["last_error"] and row["last_checked_at"] == debian["last_success_at"]
    assert row["records"] == 1 and all(item["error"] for item in row["lifecycle_sources"])
    assert set(archive.SOURCES.values()) <= set(requests) <= archive.FETCH_URLS


def test_offline_cli_partial_snapshot_imports_via_common_queue(auth_client, db_session, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(KIT))
    cli = importlib.import_module("offline_download")
    sources = importlib.import_module("offline_sources")
    seen = []

    def fetch(_transport, url, limit, timeout):
        assert limit == archive.MAX_SOURCE_BYTES and 0 < timeout <= 60
        seen.append(url)
        if url == archive.SOURCES["debian"]:
            return DEBIAN
        raise OSError("source unavailable")

    monkeypatch.setattr(sources.Transport, "fetch", fetch)
    assert "os-lifecycle" in cli.selection("all")
    code = cli.main(["--datasets", "os-lifecycle", "--mode", "updates", "--period", "7d",
                     "--output", str(tmp_path), "--quiet"])
    assert code == 2 and set(seen) <= archive.FETCH_URLS
    snapshot, = tmp_path.glob("stools-*/os-lifecycle-updates.zip")
    report = json.loads(snapshot.with_name("report.json").read_text())
    assert report["datasets"]["os-lifecycle"]["status"] == "partial"
    result = upload(auth_client, ("transfer.zip", snapshot.read_bytes()))
    assert result.status_code == 202
    run(db_session, monkeypatch)
    batch = auth_client.get(BATCHES).json()["items"][0]
    item, = batch["files"]
    assert item["kind"] == "os-lifecycle" and item["status"] == "partial" and item["warning"]
    assert batch["status"] == "partial" and batch["rebuild"] == "not_needed"
    row = card(auth_client)
    assert row["source"] == "bundle" and row["records"] == 1 and not row["pending_rebuild"]


def test_card_rejects_bad_upload_and_respects_vm_roles(client_as):
    reader = client_as({"vm": "read"})
    assert card(reader)["title"] == "Сроки поддержки ОС"
    assert reader.post(BASE + "/download").status_code == 403
    assert reader.post(BASE + "/upload", files={"files": ("test.zip", b"x")}).status_code == 403
    schedule = "/api/settings/schedules/vm/ref_os-lifecycle/0"
    assert reader.put(schedule, json={"interval_hours": 24}).status_code == 403
    admin = client_as({"vm": "admin"})
    assert admin.put(schedule, json={"interval_hours": 24, "enabled": False}).status_code == 200
    assert admin.put(schedule + "/dependencies", json={"dependencies": []}).status_code == 200
    invalid = admin.post(BASE + "/upload", files={"files": ("test.zip", b"invalid")})
    assert invalid.status_code == 202
    row = card(admin)
    assert row["last_error"] and row["last_checked_at"] is None and not row["records"]
    assert admin.post(BASE + "/upload", files={"files": ("large.zip", bytes(archive.MAX_ARCHIVE_BYTES + 1))}).status_code == 413


def test_lifecycle_schedule_uses_the_shared_queue(auth_client, db_session, monkeypatch):
    from api import collector_routes
    from api.platform.scheduler import tick
    from api.platform.sync_queue.worker import dispatch

    key = "vm/ref_os-lifecycle/0"
    saved = auth_client.put(f"/api/settings/schedules/{key}", json={"interval_hours": 24, "enabled": True})
    assert saved.status_code == 200 and saved.json()["interval_hours"] == 24
    ran = []
    monkeypatch.setattr(router, "run_ref_download",
                        lambda _db, _handle, name, _weights, _years, **opts: ran.append((name, opts["mode"])))
    monkeypatch.setattr(collector_routes, "spawn", lambda fn: fn())
    due = dt.datetime.fromisoformat(saved.json()["next_run_at"])
    run_id, = tick(db_session, due, tz=saved.json()["tz"])
    assert tick(db_session, due, tz=saved.json()["tz"]) == []
    dispatch(db_session)
    dispatch(db_session)
    queued = auth_client.get(f"/api/settings/sync-runs/{run_id}").json()
    assert queued["status"] == "done" and queued["steps"][0]["key"] == key
    assert ran == [("os-lifecycle", "auto")]
