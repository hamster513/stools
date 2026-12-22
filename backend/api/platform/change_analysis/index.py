"""Rebuildable index of differences between adjacent retained observations."""

import datetime as dt
import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import defer

from api.db.base import get_sessionmaker
from api.modules.ad.models import AdSnapshot
from api.modules.assets.external_scan_models import ExternalScanImport, ExternalScanResult
from api.modules.ksc.models import KscSnapshot
from api.modules.radar.models import NettraceSnapshot, RadarDomainObservation, RadarSnapshot

MODELS = {
    "ad": AdSnapshot,
    "ksc": KscSnapshot,
    "nginx": RadarSnapshot,
    "nettrace": NettraceSnapshot,
    "external_domains": ExternalScanResult,
}
_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="change-history")
_tasks = set()
_lock = threading.Lock()
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Ref:
    source: str
    scope: int | str
    id: int
    at: str
    token: str


@dataclass(frozen=True)
class Pair:
    previous: Ref
    current: Ref

    @property
    def key(self):
        identity = (self.previous, self.current)
        if self.current.source == "nginx":
            identity += ("nginx-v2",)
        return hashlib.sha256(repr(identity).encode()).hexdigest()


def manifest(db, data_dir, sources, *, domain=None):
    scopes = defaultdict(list)
    for source in sources:
        model = MODELS[source]
        if source == "nginx":
            scope, timestamp, version = model.server_id, model.imported_at, model.sha256
        elif source == "nettrace":
            scope, timestamp, version = model.generation, model.collected_at, model.snapshot_set_id
        elif source == "external_domains":
            saved = RadarDomainObservation
            samples = select(saved.id, saved.domain, saved.kind, saved.at).where(
                saved.kind != "dns_check").order_by(saved.at, saved.id)
            if domain:
                samples = samples.where(saved.domain == domain)
            for sid, name, kind, at in db.execute(samples):
                sid_key = f"inventory:{kind}:{name}"
                stamp = at.replace(tzinfo=at.tzinfo or dt.UTC).astimezone(dt.UTC).isoformat()
                scopes[source, sid_key].append(Ref(source, sid_key, sid, stamp, str(sid)))
            # HTTP and HTTPS (including any redirects) are independent observations.
            scope, timestamp, version = model.target, model.scanned_at, ExternalScanImport.digest
        else:
            scope = model.domain_id if source == "ad" else model.server_id
            timestamp, version = model.collected_at, model.sha256
        query = select(model.id, scope, timestamp, version).order_by(scope, timestamp, model.id)
        if source == "external_domains":
            query = query.join(ExternalScanImport, ExternalScanImport.id == model.import_id)
            if domain:
                query = query.where(model.domain == domain)
        for sid, scope_id, at, token in db.execute(query):
            if source in ("ad", "ksc"):
                path = data_dir / source / f"{sid}.json.gz"
                try:
                    stat = path.stat()
                    token = f"{token}:{stat.st_size}:{stat.st_mtime_ns}"
                except (FileNotFoundError, NotADirectoryError):
                    token = f"{token}:missing"
            stamp = at.replace(tzinfo=at.tzinfo or dt.UTC).astimezone(dt.UTC).isoformat()
            scopes[source, scope_id].append(Ref(source, scope_id, sid, stamp, str(token)))
    return scopes


def adjacent(refs):
    # A sequence within a single collection timestamp cannot be established by import ID.
    hashes = defaultdict(set)
    for ref in refs:
        hashes[ref.at].add(ref.token.split(":")[0])
    for previous, current in pairwise(refs):
        if previous.at != current.at and len(hashes[previous.at]) == len(hashes[current.at]) == 1:
            yield Pair(previous, current)


def connect(data_dir: Path):
    folder = data_dir / "change-analysis"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = folder / "history-v1.sqlite"
    conn = sqlite3.connect(path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    if conn.execute("PRAGMA user_version").fetchone()[0] != 1:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS pair (
            key TEXT PRIMARY KEY, source TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL, retry_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS event (
            id INTEGER PRIMARY KEY, pair TEXT NOT NULL REFERENCES pair(key) ON DELETE CASCADE,
            at TEXT NOT NULL, object_key TEXT NOT NULL, label TEXT NOT NULL, field TEXT NOT NULL,
            before_json TEXT, after_json TEXT
        );
        CREATE INDEX IF NOT EXISTS event_pair ON event(pair, at DESC, id DESC);
        CREATE TABLE IF NOT EXISTS alias (
            alias TEXT NOT NULL, event_id INTEGER REFERENCES event(id) ON DELETE CASCADE,
            PRIMARY KEY(alias, event_id)
        );
        CREATE INDEX IF NOT EXISTS alias_event ON alias(event_id);
        PRAGMA user_version=1;
        """)
        os.chmod(path, 0o600)
    return conn


def read_projection(db, ref, data_dir):
    from . import directory, radar

    if ref.source == "external_domains":
        if str(ref.scope).startswith("inventory:"):
            sample = db.get(RadarDomainObservation, ref.id)
            if sample is None or ref.scope != f"inventory:{sample.kind}:{sample.domain}":
                raise FileNotFoundError()
            return {sample.domain: sample.values}, []
        from .external_domains import projection

        return projection(db, ref)
    adapter = directory if ref.source in ("ad", "ksc") else radar
    model = MODELS[ref.source]
    options = (defer(RadarSnapshot.original_encrypted),) if ref.source == "nginx" else ()
    snap = db.get(model, ref.id, options=options)
    if snap is None:
        raise FileNotFoundError()
    rows = {
        key: (label, aliases, fields)
        for key, label, aliases, fields in adapter.observations(db, ref.source, snap, data_dir)
    }
    warnings = []
    if hasattr(adapter, "coverage"):
        warnings = list(
            adapter.coverage(ref.source, snap, ((key, *row) for key, row in rows.items()))
        )
    if ref.token.endswith(":missing"):
        warnings.append("Архив отсутствует, доступны только сведения из БД")
    return rows, warnings


def differences(db, pair, previous, current):
    from . import directory, radar

    source = pair.current.source
    if source == "external_domains":
        if str(pair.current.scope).startswith("inventory:"):
            _, kind, name = pair.current.scope.split(":", 2)
            if previous[name] != current[name]:
                fields = {"dns": "Адреса DNS", "routes": "Маршруты nginx", "publications": "Публикации NetTrace"}
                yield name, name, (), fields[kind], previous[name], current[name]
            return
        from .external_domains import changes

        yield from changes(previous, current)
        return
    is_radar = source in ("nginx", "nettrace")
    for key in previous.keys() & current.keys():
        old_label, old_aliases, old = previous[key]
        label, aliases, new = current[key]
        fields = (radar.comparable_fields(source, old, new) if is_radar else
                  ((f, old[f], new[f]) for f in sorted(old.keys() & new.keys())))
        for field, before, after in fields:
            if before == after:
                continue
            linked = set(old_aliases) | set(aliases)
            if not is_radar:
                # A later reuse of a DNS name is not evidence of the same directory object.
                linked = {a for a in linked if not a.startswith("host:")}
            if is_radar:
                for value in (before, after):
                    if value is not None:
                        linked.update(radar.aliases_for_field(source, field, value))
            yield key, label or old_label, linked, field, before, after
    if source == "ksc":
        snapshot = db.get(KscSnapshot, pair.current.id)
        yield from directory.global_journal_observations(db, pair.previous.id, snapshot)
        for key, field, before, after in directory.journal_observations(
            db,
            pair.previous.id,
            pair.current.id,
            {k: r[2] for k, r in previous.items()},
            {k: r[2] for k, r in current.items()},
        ):
            label, aliases, _ = current[key]
            yield (
                key,
                label,
                {a for a in [*aliases, *previous[key][1]] if not a.startswith("host:")},
                field,
                before,
                after,
            )


def encode(value):
    return None if value is None else json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def index_pair(conn, db, pair, old, new):
    before, prev_warnings = old
    after, warnings = new
    notes = sorted(set(prev_warnings or []) | set(warnings or []))
    if pair.current.source == "external_domains" and not str(pair.current.scope).startswith("inventory:"):
        target = pair.current.scope
        scanner = before.get(target, {}).get("scanner")
        if not scanner or scanner != after.get(target, {}).get("scanner"):
            notes.append("Комплекты сбора различаются или неизвестны. Исчезновение технологий не оценивалось")
    if before.keys() != after.keys() or not before or not after:
        notes.append("Сравнены объекты с данными в обоих снимках")
    status = "partial" if notes else "ready"
    key = pair.key
    conn.execute(
        "INSERT INTO pair VALUES (?,?,?,?,0)", (key, pair.current.source, status, " · ".join(notes))
    )
    for obj, label, aliases, field, prev, cur in differences(db, pair, before, after):
        eid = conn.execute(
            "INSERT INTO event(pair,at,object_key,label,field,before_json,after_json) VALUES (?,?,?,?,?,?,?)",
            (key, pair.current.at, obj, label, field, encode(prev), encode(cur)),
        ).lastrowid
        conn.executemany(
            "INSERT INTO alias(alias,event_id) VALUES (?,?)", ((a, eid) for a in set(aliases))
        )


def build(data_dir, pairs, session_factory):
    # Keep only consecutive projections in memory. Parsing happens outside request handlers.
    last_ref = last = None
    with closing(connect(data_dir)) as cache, session_factory() as db:
        for pair in pairs:
            key = pair.key
            found = cache.execute("SELECT status,retry_at FROM pair WHERE key=?", (key,)).fetchone()
            if found and (found["status"] != "error" or found["retry_at"] > time.time()):
                continue
            try:
                old = (
                    last
                    if last_ref == pair.previous
                    else read_projection(db, pair.previous, data_dir)
                )
                new = read_projection(db, pair.current, data_dir)
                db.expire_all()
                with cache:
                    cache.execute("DELETE FROM pair WHERE key=?", (key,))
                    index_pair(cache, db, pair, old, new)
                last_ref, last = pair.current, new
            except Exception as exc:
                db.rollback()
                last_ref = last = None
                missing = isinstance(exc, FileNotFoundError)
                if not missing:
                    logger.exception(
                        "Change history: %s snapshots %s/%s",
                        pair.current.source,
                        pair.previous.id,
                        pair.current.id,
                    )
                with cache:
                    cache.execute("DELETE FROM pair WHERE key=?", (key,))
                    cache.execute(
                        "INSERT INTO pair VALUES (?,?,?,?,?)",
                        (
                            key,
                            pair.current.source,
                            "gap" if missing else "error",
                            "Файл снимка недоступен" if missing else "Не удалось сравнить снимки",
                            time.time() + 300,
                        ),
                    )
            db.rollback()


def prune(data_dir, source):
    with get_sessionmaker()() as db, closing(connect(data_dir)) as cache:
        scopes = manifest(db, data_dir, [source])
        keep = {p.key for refs in scopes.values() for p in adjacent(refs)}
        obsolete = [
            r["key"]
            for r in cache.execute("SELECT key FROM pair WHERE source=?", (source,))
            if r["key"] not in keep
        ]
        with cache:
            cache.executemany("DELETE FROM pair WHERE key=?", ((key,) for key in obsolete))


def schedule(data_dir, source, pairs, *, clean=False):
    token = (data_dir, source)
    with _lock:
        if token in _tasks:
            return
        _tasks.add(token)

    def work():
        try:
            if pairs:
                build(data_dir, pairs, get_sessionmaker())
            if clean:
                prune(data_dir, source)
        finally:
            with _lock:
                _tasks.discard(token)

    _worker.submit(work)
