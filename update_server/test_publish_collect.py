"""Private collector integration tests with a temporary SQLite store and no network."""
from types import SimpleNamespace

import pytest

from . import collect
from .publish_sources import _check_trends


@pytest.fixture
def store(tmp_path):
    return collect.MirrorStore(tmp_path / "collector.db", 64 * collect.MiB)


def test_none_and_public_sources_use_only_shipped_endpoints_and_resume_checkpoints(store, tmp_path):
    target = tmp_path / "trends.zip"
    collect.configure(store, "none")
    rows = store.sources()
    assert rows and not any(row["enabled"] for row in rows)
    assert not any(collect.monitoring.settings(store).values())
    collect.export(store, target)
    assert _check_trends(target)["source_status"] == "ok"
    assert _check_trends(target)["protocol_version"] == 2

    source = rows[0]
    store.ingest(source["id"], [], {"etag": "kept"})
    custom = store.save_source({"name": "unlisted", "publisher_id": "custom", "enabled": True,
                                "url": "https://example.invalid/rss"})
    collect.configure(store, "public")
    assert not store.source(custom["id"])["enabled"]
    assert store.source(source["id"])["enabled"]
    assert store.source(source["id"])["checkpoint"] == {"etag": "kept"}
    assert not collect.monitoring.settings(store)["poc_enabled"]
    collect.configure(store, source["catalog_key"])
    assert [row["id"] for row in store.sources() if row["enabled"]] == [source["id"]]
    collect.export(store, target)
    assert _check_trends(target)["source_status"] == "partial"
    store.set_status(source["id"], {"last_success": "2026-01-01T00:00:00Z"})
    collect.export(store, target)
    healthy = _check_trends(target)
    assert healthy["source_status"] == "ok"
    store.set_status(source["id"], {"error": "failed"})
    with pytest.raises(ValueError):
        collect.export(store, target)
    assert _check_trends(target) == healthy


@pytest.mark.parametrize("selection", ("none,public", "../feed", "https://example.invalid/rss"))
def test_unknown_source_rejected_before_writes(store, selection):
    with pytest.raises(ValueError):
        collect.configure(store, selection)
    assert store.sources() == []


def test_repeated_frozen_exports_release_reader_slots_and_preserve_durable_baseline(store, tmp_path):
    target = tmp_path / "trends.zip"
    source = store.save_source({"name": "feed", "publisher_id": "feed", "url": "https://example.invalid/feed"})
    with store.connection() as db:
        db.execute("UPDATE changes SET observed_at='2020-01-01T00:00:00+00:00' "
                   "WHERE seq IN (SELECT seq FROM changes ORDER BY seq LIMIT 1)")
    store.retention({"collector_changes_days": 7}, execute=True)
    assert store.info()["cursor_floor"] == 1
    for index in range(7):
        store.ingest(source["id"], [{"external_id": "stable-id", "title": f"edition {index}",
                                    "url": "https://example.invalid/item", "text": f"edition {index}"}],
                     {"page": index})
        collect.export(store, target)
        manifest = _check_trends(target)
        assert manifest["format"] == "snapshot-v1"
        assert manifest["baseline_seq"] == store.info()["last_seq"] == index + 2
        assert manifest["until_seq"] == 2  # one source, one updated publication
    with store.connection() as db:
        assert tuple(db.execute("SELECT COUNT(*), SUM(baseline) FROM snapshots").fetchone()) == (1, 1)
    assert store.source(source["id"])["checkpoint"] == {"page": 6}
    assert not list(tmp_path.glob(".export-*"))


def test_failure_never_replaces_published_bundle_and_reserve_pauses_collection(store, tmp_path, monkeypatch):
    target = tmp_path / "trends.zip"
    store.save_source({"name": "feed", "publisher_id": "feed", "url": "https://example.invalid/feed"})
    collect.export(store, target)
    previous = _check_trends(target)
    store.save_source({"name": "feed2", "publisher_id": "feed", "url": "https://example.invalid/feed2"})

    def fail(_store, _after, path):
        path.write_bytes(b"partial")
        raise OSError("disk full")

    monkeypatch.setattr(collect, "export_bundle", fail)
    with pytest.raises(OSError):
        collect.export(store, target)
    assert _check_trends(target) == previous
    assert not list(tmp_path.glob(".export-*"))
    monkeypatch.setattr(collect.shutil, "disk_usage", lambda _: SimpleNamespace(free=2 * collect.GiB))
    assert collect.capacity(store, target, 0)
    assert not collect.capacity(store, target, 2 * collect.GiB)


def test_none_service_runs_one_offline_cycle(tmp_path, monkeypatch):
    # Redirect both container mounts into the disposable test directory.
    original_path = collect.Path
    stopped = collect.Event()
    real_wait = stopped.wait

    def stop_after_export(_seconds):
        stopped.set()
        return real_wait(0)

    def mount(value):
        if value in ("/data/collector.db", "/exchange/trends.zip"):
            return tmp_path / original_path(value).name
        return original_path(value)

    monkeypatch.setattr(collect, "Path", mount)
    monkeypatch.setattr(collect, "Event", lambda: stopped)
    monkeypatch.setattr(stopped, "wait", stop_after_export)
    monkeypatch.setattr(collect.signal, "signal", lambda *_: None)
    monkeypatch.setattr(collect.os, "umask", lambda *_: None)
    monkeypatch.setenv("STOOLS_TREND_SOURCES", "none")
    monkeypatch.setenv("STOOLS_RESERVE_BYTES", "0")
    collect.main()
    manifest = _check_trends(tmp_path / "trends.zip")
    assert manifest["source_status"] == "ok" and manifest["until_seq"] > 0
