"""Published artifacts must use the existing importers without any upstream fallback."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import zipfile
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from api.modules.vm.ghsa_models import VmRefGhsa
from api.modules.vm.models import VmRefNvd, VmRefState
from api.modules.vm.services import refs
from api.modules.vm.sync_models import VmRefSyncState
from tests.vm import test_remote_transport
from tests.vm.test_ghsa_import import ID, OTHER, advisory, archive
from tests.vm.test_ref_update_import import BASE, TARGET, Handle, bundle, seed

signed_mirror = test_remote_transport.mirror


def published(path, *, target=None, base=None):
    return {"mode": "updates" if base else "full", "base": base, "target": target,
            "filename": path.name, "size": path.stat().st_size, "path": path}


class Mirror:
    def __init__(self):
        self.feeds = {}
        self.fetched = []
        self.applied = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def entries(self, name):
        return self.feeds[name]

    def download(self, entry):
        self.fetched.append(entry["filename"])
        return entry["path"]

    def is_applied(self, name, entry):
        return self.applied.get(name) == entry

    def mark_applied(self, name, entry):
        self.applied[name] = entry


@pytest.fixture
def mirror(monkeypatch):
    from api.modules.vm.services import remote_settings, remote_transport

    client = Mirror()
    monkeypatch.setattr(remote_settings, "load_remote_settings", lambda db: SimpleNamespace(mode="server"))
    monkeypatch.setattr(remote_transport, "RemoteClient", lambda db: client)
    monkeypatch.setattr(refs, "load_proxy", lambda db: pytest.fail("unexpected upstream connection"))
    return client


def full_nvd(tmp_path, stamp=BASE["cursor"]):
    path = tmp_path / "nvd-full.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.writestr("nvdcve-2.0-2025.json", json.dumps({
            "timestamp": stamp, "vulnerabilities": [{"cve": {"id": "CVE-2025-1111"}}],
        }))
    return published(path, target=BASE)


def test_server_nvd_bootstrap_replay_and_gap(db_session, tmp_path, mirror, monkeypatch):
    db = db_session
    rebuilt = []
    monkeypatch.setattr("api.modules.vm.services.bundle._rebuild", lambda *args: rebuilt.append(args[2]))
    full = full_nvd(tmp_path)
    delta = bundle(tmp_path, [{"name": "nvd", "mode": "delta", "base": BASE, "target": TARGET,
                               "paths": ["nvd/add.json"]}],
                   {"nvd/add.json": {"vulnerabilities": [{"cve": {"id": "CVE-2025-2222"}}]}})
    mirror.feeds["nvd"] = [full, published(delta, base=BASE, target=TARGET)]
    with pytest.raises(ValueError, match="Full"):
        refs.run_ref_download(db, Handle(db), "nvd", None, mode="updates")
    assert not mirror.fetched
    refs.run_ref_download(db, Handle(db), "nvd", None)
    assert db.get(VmRefSyncState, "nvd").checkpoint == TARGET
    assert db.get(VmRefNvd, "CVE-2025-1111") and db.get(VmRefNvd, "CVE-2025-2222")
    refs.run_ref_download(db, Handle(db), "nvd", None, mode="updates")
    assert rebuilt == [{"nvd"}]
    assert mirror.fetched == ["nvd-full.zip", "updates.zip"]
    mirror.feeds["nvd"] = [full]
    for mode in ("updates", "auto"):
        with pytest.raises(ValueError, match="Full"):
            refs.run_ref_download(db, Handle(db), "nvd", None, mode=mode)
    assert mirror.fetched == ["nvd-full.zip", "updates.zip"]
    assert db.get(VmRefSyncState, "nvd").checkpoint == TARGET


def test_rotated_full_keeps_an_incremental_path():
    from api.modules.vm.services.remote_import import plan_chain

    a, b, c, d, e = ({"revision": value * 40} for value in "abcde")
    entries = [{"mode": "full" if not base else "updates", "target": target, "base": base}
               for base, target in [(None, a), (a, b), (b, d), (None, c), (c, d), (d, e)]]
    assert plan_chain("ghsa", entries, b, "auto") == [entries[2], entries[5]]
    assert plan_chain("ghsa", entries, b, "full") == entries[3:]
    assert plan_chain("ghsa", entries, None, "auto") == entries[3:]
    assert plan_chain("ghsa", entries, e, "updates") == []


def test_stale_checkpoint_cannot_substitute_for_a_loaded_catalog(db_session, tmp_path, mirror, monkeypatch):
    db_session.add(VmRefSyncState(name="nvd", checkpoint=BASE))
    db_session.commit()
    mirror.feeds["nvd"] = [full_nvd(tmp_path)]
    with pytest.raises(ValueError, match="Full"):
        refs.run_ref_download(db_session, Handle(db_session), "nvd", None, mode="updates")
    assert not mirror.fetched
    monkeypatch.setattr("api.modules.vm.services.bundle._rebuild", lambda *args: None)
    refs.run_ref_download(db_session, Handle(db_session), "nvd", None)
    assert db_session.get(VmRefNvd, "CVE-2025-1111")


def test_server_rejects_an_oversized_snapshot_before_transfer(db_session, mirror):
    from api.modules.vm.core.os_lifecycle_archive import MAX_ARCHIVE_BYTES

    mirror.feeds["os-lifecycle"] = [{"mode": "full", "size": MAX_ARCHIVE_BYTES + 1}]
    with pytest.raises(ValueError, match="лимит"):
        refs.run_ref_download(db_session, Handle(db_session), "os-lifecycle", None)
    assert not mirror.fetched


def test_server_import_ghsa_full_and_revision_deletion(db_session, tmp_path, mirror, monkeypatch):
    monkeypatch.setattr("api.modules.vm.services.bundle._rebuild", lambda *args: None)
    db = db_session
    base, target = {"revision": "a" * 40}, {"revision": "b" * 40}
    inner = archive(tmp_path, [advisory(), advisory(OTHER)])
    with zipfile.ZipFile(inner, "a") as out:
        out.comment = base["revision"].encode()
    path = tmp_path / "ghsa-full.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.write(inner, "advisory-database.zip")
    delta = bundle(tmp_path, [{"name": "ghsa", "mode": "delta", "base": base,
                               "target": target, "deleted_ids": [OTHER]}], {})
    mirror.feeds["ghsa"] = [published(path, target=base), published(delta, base=base, target=target)]
    refs.run_ref_download(db, Handle(db), "ghsa", None)
    assert db.get(VmRefGhsa, ID) and db.get(VmRefGhsa, OTHER) is None
    assert db.get(VmRefSyncState, "ghsa").checkpoint == target


@pytest.mark.parametrize("kind", ["bad_full", "bad_delta"])
def test_server_catalog_must_match_archive_before_commit(db_session, tmp_path, mirror, kind):
    db = db_session
    seed(db, "nvd", BASE)
    db.add(VmRefNvd(cve_id="CVE-2025-3333", year=2025))
    db.commit()
    if kind == "bad_full":
        entry = full_nvd(tmp_path, TARGET["cursor"])
    else:
        wrong = {**TARGET, "cursor": "2025-03-01T00:00:00Z"}
        path = bundle(tmp_path, [{"name": "nvd", "mode": "unchanged", "base": BASE,
                                  "target": wrong}], {})
        entry = published(path, base=BASE, target=TARGET)
    mirror.feeds["nvd"] = [entry]
    with pytest.raises(ValueError, match="каталог"):
        refs.run_ref_download(db, Handle(db), "nvd", None, mode="full" if kind == "bad_full" else "updates")
    assert db.get(VmRefSyncState, "nvd").checkpoint == BASE
    assert db.get(VmRefNvd, "CVE-2025-3333")
    assert not mirror.applied


def _download(client, name, mode="auto"):
    response = client.post(f"/api/vm/refs/{name}/download", json={"mode": mode})
    assert response.status_code == 202
    job = client.get(f"/api/vm/jobs/{response.json()['job_id']}").json()
    assert job["status"] == "done", job.get("error")


@pytest.mark.parametrize(("name", "fixtures"), [
    ("epss", ["epss.csv"]), ("kev", ["kev.json"]), ("exploitdb", ["exploits.csv"]),
    ("msf", ["msf.json"]), ("attack", ["ctid-kev.json", "attack_to_cve.csv"]),
])
def test_server_snapshot_reuses_verified_version(auth_client, db_session, tmp_path, mirror, name, fixtures):
    import gzip

    from api.modules.vm.core.ref_updates import SNAPSHOTS
    from tests.vm.test_refs import FIXTURES

    path = tmp_path / f"{name}-full.zip"
    with zipfile.ZipFile(path, "w") as out:
        for fixture, (filename, _) in zip(fixtures, SNAPSHOTS[name], strict=True):
            data = (FIXTURES / fixture).read_bytes()
            out.writestr(filename, gzip.compress(data) if filename.endswith(".gz") else data)
    mirror.feeds[name] = [published(path)]
    _download(auth_client, name)
    assert db_session.get(VmRefState, name).records > 0
    _download(auth_client, name, "updates")
    db_session.expire_all()
    assert db_session.get(VmRefSyncState, name).last_mode == "unchanged"
    assert mirror.fetched == [path.name]


def _intel_archive(name):
    from tests.siem_hunting.test_intel import bundle as intel_zip
    from tests.siem_hunting.test_intel import item

    if name == "news":
        return intel_zip()
    sources = [{"id": "test-feed", "name": "Rules", "kind": "rule", "url": "https://example.org/rules",
                "status": "ok", "items": 1}]
    return intel_zip([item(kind="rule", format=name)], manifest_change={"sources": sources})


@pytest.mark.parametrize("name", ["news", "sigma", "elastic"])
def test_server_intel_uses_existing_importer(auth_client, db_session, tmp_path, mirror, name):
    from api.modules.siem.hunting.models import ThIntelItem
    from api.modules.vm.trend_models import VmTrendPublication

    path = tmp_path / f"{name}-full.zip"
    path.write_bytes(_intel_archive(name))
    mirror.feeds[name] = [published(path)]
    _download(auth_client, name)
    _download(auth_client, name)
    assert mirror.fetched == [path.name]
    assert db_session.scalar(select(func.count()).select_from(ThIntelItem)) == 1
    assert db_session.scalar(select(func.count()).select_from(VmTrendPublication)) == int(name == "news")


@pytest.mark.parametrize("name", ["news", "sigma", "elastic"])
def test_scheduled_intel_uses_only_the_signed_server(auth_client, db_session, signed_mirror, name, monkeypatch):
    from api import collector_routes
    from api.modules.siem.hunting.models import ThIntelItem
    from api.platform.scheduler import PlatformSchedule, tick
    from api.platform.sync_queue.worker import dispatch

    schedule = f"vm/ref_{name}/0"
    timing = {"interval_hours": 24, "enabled": True}
    schedule_url = f"/api/settings/schedules/{schedule}"
    assert auth_client.put(schedule_url, json=timing).status_code == 404
    assert auth_client.post(f"/api/vm/refs/{name}/download").status_code == 400
    # Serve a real native ZIP through the same HTTP transport as the signed-catalog tests.
    data = signed_mirror["package"] = _intel_archive(name)
    info = signed_mirror["catalog"]["datasets"]["news"][0]
    info.update(sha256=hashlib.sha256(data).hexdigest(), filename=f"{name}-full.zip", size=len(data))
    signed_mirror["catalog"]["datasets"] = {name: [info]}
    settings = "/api/settings/updates"
    assert auth_client.put(settings, json=signed_mirror["config"]).status_code == 200
    saved = auth_client.put(schedule_url, json=timing)
    assert saved.status_code == 200
    # Keep unrelated platform maintenance schedules out of this dispatch.
    row = db_session.scalar(select(PlatformSchedule).where(
        PlatformSchedule.module == "vm", PlatformSchedule.kind == f"ref_{name}",
        PlatformSchedule.target_id == 0).limit(1))
    due = db_session.scalar(select(func.min(PlatformSchedule.next_run_at))) - dt.timedelta(seconds=1)
    row.next_run_at = due
    db_session.commit()
    monkeypatch.setattr(collector_routes, "spawn", lambda fn: fn())
    run_id, = tick(db_session, due, tz=saved.json()["tz"])
    dispatch(db_session)
    dispatch(db_session)
    queued = auth_client.get(f"/api/settings/sync-runs/{run_id}").json()
    assert queued["status"] == "done" and queued["steps"][0]["key"] == schedule
    assert db_session.scalar(select(func.count()).select_from(ThIntelItem)) == 1
    assert auth_client.get(settings).json()["applied"][name]["sha256"] == info["sha256"]
    _download(auth_client, name)
    packages = [req for req in signed_mirror["calls"] if req.url.path.startswith("/v1/packages/")]
    assert len(packages) == 1


@pytest.mark.parametrize("name", ["trivy", "oval", "os-lifecycle"])
def test_server_version_checks_avoid_external_sources(auth_client, db_session, tmp_path, mirror, monkeypatch, name):
    from api.modules.vm.core import os_lifecycle_archive as lifecycle
    from api.modules.vm.services import (
        os_lifecycle_reference,
        trivy_reference,
        trivy_update,
        vendor_bulletins,
    )
    from tests.vm.test_os_lifecycle_delivery import DEBIAN
    from tests.vm.test_trivy_offline_update import envelope, layer
    from tests.vm.test_vendor_oval_delivery import Sources, pack

    def direct(*args, **kwargs):
        pytest.fail("tried an external source")

    for service in (trivy_reference, vendor_bulletins, os_lifecycle_reference):
        monkeypatch.setattr(service, "download", direct)
    if name == "trivy":
        monkeypatch.setattr(trivy_update, "validate_database", lambda cache: None)
        path = envelope(tmp_path / "trivy-full.zip", layer())
    elif name == "oval":
        monkeypatch.setattr(vendor_bulletins, "_BUNDLED", tmp_path / "absent")
        path = pack(tmp_path, Sources())
    else:
        def fetch(url):
            if url == lifecycle.SOURCES["debian"]:
                return DEBIAN
            raise OSError("source unavailable")

        path = tmp_path / "os-lifecycle-full.zip"
        path.write_bytes(lifecycle.encode_archive(lifecycle.collect(fetch)))
    mirror.feeds[name] = [published(path)]
    _download(auth_client, name)
    _download(auth_client, name, "updates")
    assert db_session.get(VmRefSyncState, name).last_mode == "unchanged"
    assert mirror.fetched == [path.name]


def test_server_mitre_stays_pending_until_accepted(auth_client, db_session, tmp_path, mirror, monkeypatch):
    from api.db.models import AttackBundleRow
    from api.modules.attack.services import download_job
    from tests.api.test_attack_bundle import bundle_file

    monkeypatch.setattr(download_job, "load_proxy", lambda db: pytest.fail("direct MITRE download"))
    path = tmp_path / "mitre-full.json"
    path.write_bytes(bundle_file([{"id": "T1059", "name": "Shell"}], version="21.0"))
    entry = {**published(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
             "created_at": dt.datetime.now(dt.UTC).isoformat()}
    mirror.feeds["mitre"] = [entry]
    assert auth_client.post("/api/settings/attack/download").status_code == 202
    from api.modules.vm.services.remote_settings import applied_data
    assert download_job.pending(db_session).version == "21.0"
    assert "mitre" not in applied_data(db_session)
    assert auth_client.post("/api/settings/attack/download").status_code == 202
    assert mirror.fetched == [path.name]
    assert db_session.get(AttackBundleRow, 1).version != "21.0"
    download_job.apply_pending(db_session, "tester")
    assert db_session.get(AttackBundleRow, 1).version == "21.0"
    assert not download_job.pending(db_session)
    assert applied_data(db_session)["mitre"]["sha256"] == entry["sha256"]


def test_trivy_version_probe_and_sbom_disable_online_checks(monkeypatch, tmp_path):
    from api.modules.vm.services import trivy_scan

    calls = []

    def observe(args, **options):
        calls.append(args)
        assert options["env"]["TRIVY_SKIP_VERSION_CHECK"] == "true"
        assert options["env"]["TRIVY_DISABLE_TELEMETRY"] == "true"
        raise OSError("no local binary")

    monkeypatch.setattr(trivy_scan.subprocess, "Popen", observe)
    with pytest.raises(trivy_scan.ScanError):
        trivy_scan._scanner_version("trivy", ("test",))
    monkeypatch.setattr(trivy_scan, "_context", lambda cache: ("trivy", cache, "1.0", "local"))
    with pytest.raises(trivy_scan.ScanError):
        trivy_scan.scan_cached({"components": []}, tmp_path)
    assert [args[1] for args in calls] == ["version", "sbom"]
    assert {"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-vex-repo-update",
            "--skip-version-check", "--disable-telemetry"}.issubset(calls[1])


def test_files_block_downloads_at_both_queue_boundaries(auth_client, db_session, monkeypatch, mirror):
    from api.modules.attack.services import download_job
    from api.modules.vm.routers import refs as router
    from api.modules.vm.services import remote_settings

    pending = []
    job_id = router.start_download(db_session, "scheduler", pending.append, name="trivy")
    monkeypatch.setattr(remote_settings, "load_remote_settings", lambda db: SimpleNamespace(mode="files"))
    pending[0]()
    job = auth_client.get(f"/api/vm/jobs/{job_id}").json()
    assert job["status"] == "failed" and "Только файлы" in job["error"]
    for url in ("/api/settings/attack/download", "/api/vm/refs/trivy/download", "/api/vm/refs/news/download"):
        assert auth_client.post(url).status_code == 400
    with pytest.raises(ValueError, match="Только файлы"):
        download_job.run_download(db_session, Handle(db_session), lambda: pytest.fail("direct MITRE"))
    assert not mirror.fetched


def test_files_mode_still_accepts_local_uploads(auth_client, db_session, monkeypatch):
    from api.modules.vm.services import remote_settings
    from tests.vm.test_refs import FIXTURES

    monkeypatch.setattr(remote_settings, "load_remote_settings", lambda db: SimpleNamespace(mode="files"))
    files = {"files": ("kev.json", (FIXTURES / "kev.json").read_bytes(), "application/json")}
    posted = auth_client.post("/api/vm/refs/kev/upload", files=files)
    assert posted.status_code == 202
    job = auth_client.get(f"/api/vm/jobs/{posted.json()['job_id']}").json()
    assert job["status"] == "done" and db_session.get(VmRefState, "kev").records == 3


def test_server_download_failure_never_uses_direct(db_session, tmp_path, mirror, monkeypatch):
    mirror.feeds["nvd"] = [full_nvd(tmp_path)]

    def fail(_entry):
        raise ValueError("unavailable")

    monkeypatch.setattr(mirror, "download", fail)
    with pytest.raises(ValueError, match="unavailable"):
        refs.run_ref_download(db_session, Handle(db_session), "nvd", None,
                              http_factory=lambda: pytest.fail("direct NVD"))
    assert not db_session.get(VmRefSyncState, "nvd")
    assert not mirror.applied
