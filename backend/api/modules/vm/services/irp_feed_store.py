"""Private, replaceable snapshot cache. Only the producer writes to this directory."""

from __future__ import annotations

import base64
import fcntl
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, closing, contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from api import irp_config
from api.modules.vm.core.priority import priority_policy
from api.settings import Settings

if TYPE_CHECKING:
    from api.modules.vm.services.irp_feed_view import Snapshot

log = logging.getLogger(__name__)
REFRESH = timedelta(hours=24)
TTL = timedelta(hours=72)
ID = re.compile("[0-9a-f]{32}")


class Position(BaseModel, extra="forbid"):
    snapshot: str = ""
    limit: int = Field(ge=1, le=1000)
    asset: int = Field(default=-(2**63), ge=-(2**63), lt=2**63)
    cve: str = Field(default="", max_length=32)
    coverage: int = Field(default=0, ge=0, lt=2**63)


def _namespace(settings: Settings) -> bytes:
    salt = bytes.fromhex((_root(settings) / "installation").read_text())
    if len(salt) != 32:
        raise ValueError("Invalid installation namespace")
    return salt


def _mac(settings: Settings, purpose: bytes, data: bytes) -> bytes:
    token = settings.irp_service_token.get_secret_value().encode()
    # The consumer knows the bearer. Only STools must be able to issue a position.
    key = hmac.digest(_namespace(settings), b"thewasp-feed-v1.2/" + purpose + b"/" + token, "sha256")
    return hmac.digest(key, data, "sha256")


def encode(pos: Position, settings: Settings) -> str:
    payload = pos.model_dump_json().encode()
    return base64.urlsafe_b64encode(payload + _mac(settings, b"cursor", payload)).decode()


def decode(cursor: str, settings: Settings) -> Position:
    try:
        raw = base64.b64decode(cursor, altchars=b"-_", validate=True)
        payload, tag = raw[:-32], raw[-32:]
        if base64.urlsafe_b64encode(raw).decode() == cursor and hmac.compare_digest(
            tag, _mac(settings, b"cursor", payload)
        ):
            position = Position.model_validate_json(payload)
            if ID.fullmatch(position.snapshot):
                return position
    except (OSError, ValueError):
        pass
    raise HTTPException(422, "invalid_cursor")


def _scopes(settings: Settings) -> set[str]:
    return {s.strip() for s in settings.irp_enrichment_scopes.split(",")}


def _enabled(settings: Settings) -> bool:
    return bool(settings.irp_service_token.get_secret_value() and "vm_findings" in _scopes(settings))


def _binding(settings: Settings, sid: str) -> str:
    context = [sid, "exposure" in _scopes(settings), priority_policy()]
    if settings._irp_feed_epoch:
        context.append(settings._irp_feed_epoch)
    return _mac(settings, b"access", json.dumps(context, sort_keys=True).encode()).hex()


def _root(settings: Settings) -> Path:
    return settings.data_dir / "thewasp-vm-v1"


def _files(root: Path) -> list[Path]:
    # First 16 hex digits are the snapshot UTC timestamp in microseconds.
    return sorted((p for p in root.glob("*.sqlite") if ID.fullmatch(p.stem)), reverse=True)


def _created(path: Path) -> datetime:
    return datetime.fromtimestamp(int(path.stem[:16], 16) / 1e6, UTC)


@contextmanager
def _read(path: Path) -> Iterator[sqlite3.Connection]:
    uri = path.absolute().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as cache:
        yield cache


def _valid(cache: sqlite3.Connection, settings: Settings, sid: str) -> bool:
    row = cache.execute("SELECT binding FROM metadata").fetchone()
    return bool(row and hmac.compare_digest(row[0], _binding(settings, sid)))


@contextmanager
def open_snapshot(settings: Settings, sid: str) -> Iterator[Snapshot]:
    from api.modules.vm.services.irp_feed_view import Snapshot

    if not _enabled(settings):
        raise HTTPException(403, "vm_findings_scope_required")
    root = _root(settings)
    if sid and not ID.fullmatch(sid):
        raise HTTPException(409, "snapshot_expired")
    now = datetime.now(UTC)
    for path in _files(root):
        if (sid and path.stem != sid) or now >= _created(path) + TTL:
            continue
        try:
            with _read(path) as cache:
                if not _valid(cache, settings, path.stem):
                    continue
                yield Snapshot(cache)
                return
        except (sqlite3.Error, OSError, ValueError, KeyError) as exc:
            log.warning("TheWASP snapshot unavailable (%s)", type(exc).__name__)
            if sid and not path.exists():
                raise HTTPException(409, "snapshot_expired") from None
            raise HTTPException(503, "snapshot_unavailable") from None
    if sid:
        raise HTTPException(409, "snapshot_expired")
    raise HTTPException(503, "snapshot_not_ready")


def rebuild(
    db: Session, settings: Settings, *, force: bool = False, stopping: Callable[[], bool] = lambda: False,
    publication: Callable[[], AbstractContextManager[bool]] = lambda: nullcontext(True),
) -> str | None:
    """Requires a fresh session. A failure never changes the last published file."""
    if not _enabled(settings):
        return None
    from api.modules.vm.services.irp_feed_build import populate

    root = _root(settings)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / "writer.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        now = datetime.now(UTC)
        ready = False
        for path in _files(root):
            if now >= _created(path) + TTL:
                path.unlink()
            elif not force and now < _created(path) + REFRESH:
                try:
                    with _read(path) as cache:
                        ready |= _valid(cache, settings, path.stem)
                except sqlite3.Error:
                    pass
        if ready:
            return None
        namespace = root / "installation"
        if not namespace.exists():
            # A missing namespace on an existing volume would silently change every key.
            if _files(root):
                raise ValueError("Missing installation namespace")
            namespace.touch(mode=0o600, exist_ok=False)
            namespace.write_text(secrets.token_hex(32))
        salt = _namespace(settings)
        staging = root / "building.tmp"
        staging.unlink(missing_ok=True)
        staging.touch(mode=0o600)
        try:
            db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
            as_of = db.scalar(text("SELECT transaction_timestamp()")).astimezone(UTC)
            sid = f"{int(as_of.timestamp() * 1e6):016x}" + secrets.token_hex(8)
            with closing(sqlite3.connect(staging)) as cache:
                cache.executescript("""
                    PRAGMA journal_mode=OFF;
                    PRAGMA synchronous=OFF;
                    PRAGMA cache_size=-32768;
                    CREATE TABLE metadata(binding TEXT, header TEXT, policy TEXT);
                    CREATE TABLE assets(a INTEGER PRIMARY KEY, prefix TEXT UNIQUE, data TEXT);
                    CREATE TABLE hosts(h INTEGER PRIMARY KEY, data TEXT);
                    CREATE TABLE cves(c TEXT PRIMARY KEY, summary TEXT, data TEXT) WITHOUT ROWID;
                    CREATE TABLE pairs(a INTEGER, c TEXT, evidence TEXT, PRIMARY KEY(a,c)) WITHOUT ROWID;
                    CREATE TABLE extras(a INTEGER, c TEXT, kind TEXT, data TEXT,
                                        PRIMARY KEY(a,c,kind)) WITHOUT ROWID;
                    CREATE TABLE coverage(seq INTEGER PRIMARY KEY, data TEXT);
                """)
                states, policy = populate(
                    db, cache, settings.data_dir, salt, as_of, "exposure" in _scopes(settings), stopping
                )
                header = {
                    "snapshot_id": sid,
                    "as_of": as_of.isoformat(),
                    "expires_at": (as_of + TTL).isoformat(),
                    "source_states": states,
                }
                cache.execute(
                    "INSERT INTO metadata VALUES(?,?,?)",
                    (_binding(settings, sid), json.dumps(header), json.dumps(policy)),
                )
                cache.commit()
            if stopping() or datetime.now(UTC) >= as_of + REFRESH:
                return None
            with staging.open("rb") as file:
                os.fsync(file.fileno())
            with publication() as current:
                if not current:
                    return None
                staging.replace(root / (sid + ".sqlite"))
                return sid
        finally:
            staging.unlink(missing_ok=True)


# The local writer wakes immediately. Other API processes check the committed policy
# independently, even if the scope was off when their lifespan started.
POLICY_POLL_SECONDS = 5


def start(factory: Callable[[], Session], settings: Settings) -> Callable[[], None]:
    stop = threading.Event()

    def build(policy: irp_config.Policy) -> None:
        @contextmanager
        def publication() -> Iterator[bool]:
            # Never read the current policy from the REPEATABLE READ data snapshot.
            # Serialize only the final rename with a concurrent admin change.
            with factory() as guard:
                active = irp_config.load(guard, settings, lock=True)
                yield not stop.is_set() and active.revision == policy.revision

        with factory() as db:
            rebuild(db, policy.settings, stopping=stop.is_set, publication=publication)

    def loop() -> None:
        previous = None
        next_check = 0.0
        while not stop.is_set():
            irp_config.policy_changed.clear()
            try:
                with factory() as db:
                    policy = irp_config.load(db, settings)
                changed = previous != policy.revision
                previous = policy.revision
                if _enabled(policy.settings) and not stop.is_set() and (changed or time.monotonic() >= next_check):
                    try:
                        build(policy)
                    finally:
                        # Poll for policy changes often, but keep the rebuild interval on failure.
                        next_check = time.monotonic() + 900
            except Exception as exc:  # noqa: BLE001 — never log exception parameters
                log.warning("TheWASP snapshot build failed (%s)", type(exc).__name__)
            if not stop.is_set():
                irp_config.policy_changed.wait(POLICY_POLL_SECONDS)

    thread = threading.Thread(target=loop, name="thewasp-vm-feed", daemon=True)
    thread.start()

    def shutdown() -> None:
        stop.set()
        irp_config.policy_changed.set()
        thread.join(timeout=5)

    return shutdown
