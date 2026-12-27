"""Private, headless STools trend collector. Clients read published ZIPs only."""
import json
import logging
import os
import shutil
import signal
import tempfile
import time
import zipfile
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Event

from stools_threat_collector import catalog, monitoring
from stools_threat_collector.bundle import export_bundle
from stools_threat_collector.contracts import Source
from stools_threat_collector.retention import prune_snapshots
from stools_threat_collector.storage import Store

MiB = 1024**2
GiB = 1024 * MiB
LOG = logging.getLogger("collector")


class MirrorStore(Store):
    """Bound the dedicated SQLite database without affecting standalone collectors."""

    def __init__(self, path: Path, quota: int):
        self.quota = quota
        super().__init__(path)

    @contextmanager
    def connection(self):
        with super().connection() as db:
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            db.execute(f"PRAGMA max_page_count={max(1, self.quota // page_size)}")
            yield db

    def info(self):
        statuses = [source["status"] for source in self.sources() if source["enabled"]]
        partial = any(status.get("error") or status.get("continuation")
                      or not status.get("last_success") for status in statuses)
        failed = statuses and all(status.get("error") for status in statuses)
        return {**super().info(), "source_status": "error" if failed else "partial" if partial else "ok"}


def configure(store: Store, selection: str) -> None:
    # Validate selection and endpoint identities against the installed catalog,
    # including duplicate shipped keys for a single normalized source URL.
    shipped = json.loads(Path(catalog.__file__).with_name("sources.json").read_text())
    defaults = [Source.model_validate(item).model_dump(mode="json") for item in shipped]
    known = {item["catalog_key"]: item for item in defaults}
    selected = {name.strip() for name in selection.split(",")}
    if selected not in ({"public"}, {"none"}) and not selected <= known.keys():
        raise ValueError("unknown source selection")
    urls = {item["url"] for item in defaults if ("public" in selected or item["catalog_key"] in selected)
            and not item["retired"] and item["telegram_mode"] == "web"}
    catalog.import_catalog(store, shipped)
    identity = ("adapter", "url", "fallback_urls", "telegram_mode", "telegram_channel", "proxy_profile")
    for row in store.sources():
        expected = known.get(row.get("catalog_key"))
        enabled = bool(row["url"] in urls and expected and not row.get("retired")
                       and all(row.get(field) == expected[field] for field in identity))
        if row["enabled"] != enabled:
            config = {k: v for k, v in row.items() if k not in ("status", "id", "checkpoint")}
            store.save_source({**config, "enabled": enabled}, row["id"])
    active = bool(urls)
    # Protocol 1 holds enrichment records in a pending queue instead of exporting them.
    store.enable_protocol_v2()
    monitoring.settings(store, {"collection_enabled": active, "enrichment_enabled": active, "poc_enabled": False})


def _release_snapshots(store):
    # This DB has one exporter and no API readers. The immutable ZIP replaces
    # the 24-hour reader lease. Keep the durable retention baseline untouched.
    now = datetime.now(UTC).isoformat()
    with store.connection() as db:
        db.execute("UPDATE snapshots SET expires_at=? WHERE id IN "
                   "(SELECT id FROM snapshots WHERE baseline=0 AND expires_at>? LIMIT 4)", (now, now))
        prune_snapshots(db, now)


def _unchanged(target: Path, state: dict) -> bool:
    if not target.is_file():
        return False
    try:
        with zipfile.ZipFile(target) as archive:
            if archive.getinfo("manifest.json").file_size > 65536:
                return False
            last = json.loads(archive.read("manifest.json"))
        return (last.get("baseline_seq", last["until_seq"]) == state["last_seq"]
                and all(last.get(key) == state.get(key) for key in ("collector_id", "epoch", "source_status"))
                and last.get("event_protocol_version", last["protocol_version"]) == state["protocol_version"])
    except (ValueError, KeyError, zipfile.BadZipFile):
        return False


def export(store: Store, target: Path) -> None:
    state = store.info()
    if state.get("source_status") == "error":
        raise ValueError("all enabled sources failed")
    if _unchanged(target, state):
        os.utime(target)  # producer heartbeat, without regenerating or rotating an identical ZIP
        return
    try:
        with tempfile.TemporaryDirectory(prefix=".export-", dir=target.parent) as tmp:
            bundle = Path(tmp) / "trends.zip"
            export_bundle(store, 0, bundle)
            with zipfile.ZipFile(bundle) as archive:
                if sum(member.file_size for member in archive.infolist()) > 500 * MiB:
                    raise ValueError("collector bundle exceeds importer limit")
            with bundle.open("rb") as stream:
                os.fsync(stream.fileno())
            os.replace(bundle, target)
    finally:
        _release_snapshots(store)


def capacity(store: MirrorStore, target: Path, reserve: int) -> bool:
    # SQLite reuses free pages after journal pruning; counting the physical
    # database alone would permanently pause a collector after a large export.
    with store.connection() as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0] - db.execute("PRAGMA freelist_count").fetchone()[0]
        used = pages * db.execute("PRAGMA page_size").fetchone()[0]
    return (used < store.quota * 9 // 10
            and min(shutil.disk_usage(path).free for path in (store.path.parent, target.parent)) >= reserve + GiB)


def main():
    os.umask(0o077)
    quota = int(os.getenv("STOOLS_COLLECTOR_QUOTA_BYTES", str(2 * GiB)))
    reserve = int(os.getenv("STOOLS_RESERVE_BYTES", str(3 * GiB)))
    days = int(os.getenv("STOOLS_TREND_RETENTION_DAYS", "7"))
    interval = max(60, int(os.getenv("STOOLS_EXPORT_SECONDS", "900")))
    if not 1 <= days <= 3650 or quota < MiB or reserve < 0:
        raise ValueError("invalid collector storage limits")
    store = MirrorStore(Path("/data/collector.db"), quota)
    selection = os.getenv("STOOLS_TREND_SOURCES", "public").strip()
    configure(store, selection)
    stopped = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopped.set())
    target = Path("/exchange/trends.zip")
    for stale in target.parent.glob(".export-*"):
        if stale.is_dir() and not stale.is_symlink():
            shutil.rmtree(stale)
    _release_snapshots(store)
    runner = None
    next_export = next_retention = 0
    try:
        while not stopped.is_set():
            now = time.monotonic()
            try:
                if now >= next_retention and shutil.disk_usage(store.path.parent).free >= reserve + GiB:
                    next_retention = now + 3600  # back off after a failed cleanup
                    retention = dict.fromkeys(("collector_changes_days", "successful_jobs_days",
                                               "failed_jobs_days", "source_runs_days"), days)
                    store.retention(retention, execute=True)
                    next_retention = now + 86400
                if not capacity(store, target, reserve):
                    if runner:
                        runner.close()
                        runner = None
                    LOG.warning("Collection paused due to disk limits")
                else:
                    if runner and not (runner.thread.is_alive() and runner.metadata_thread.is_alive()):
                        runner.close()
                        runner = None
                    if selection != "none" and runner is None:
                        from stools_threat_collector.scheduler import Runner
                        runner = Runner(store)
                        runner.start()
                    if now >= next_export:
                        next_export = now + interval
                        export(store, target)
            except Exception as exc:  # noqa: BLE001 - preserve the previous package, retry without exposing credentials
                LOG.error("Collector maintenance failed (%s), previous package preserved", type(exc).__name__)
            stopped.wait(30)
    finally:
        if runner:
            runner.close()


if __name__ == "__main__":
    main()
