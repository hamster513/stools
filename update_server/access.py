"""Read-only key validation shared by delivery and administration."""

import hashlib
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def iso_time(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat().replace("+00:00", "Z")


def verifier(token: str) -> bytes:
    # Each input is an independent 256-bit random value, never a user password.
    return hashlib.sha256(token.encode("ascii")).digest()


@contextmanager
def database(path: Path, mode: str = "ro"):
    connection = sqlite3.connect(f"{path.absolute().as_uri()}?mode={mode}", uri=True, timeout=2)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA trusted_schema = OFF")
        with connection:
            yield connection
    finally:
        connection.close()


@dataclass(frozen=True)
class Grant:
    system_id: str
    key_id: str
    expires_at: int


@dataclass(frozen=True)
class KeyStore:
    path: Path
    epoch: Path

    @classmethod
    def from_env(cls):
        path = Path(os.environ["STOOLS_KEYS_DB"])
        return cls(path, Path(os.getenv("STOOLS_KEYS_EPOCH", f"{path}.epoch")))

    def verify_epoch(self, db: sqlite3.Connection) -> None:
        # The independent, unbacked marker changes with every mutation. A stale
        # copy, a missing marker or an interrupted write must all fail closed.
        row = db.execute("SELECT epoch FROM revision WHERE id=1 LIMIT 1").fetchone()
        with self.epoch.open("rb") as stream:
            marker = stream.read(33)
        if not row or len(marker) != 32 or not secrets.compare_digest(marker, row["epoch"]):
            raise sqlite3.DatabaseError("key revision mismatch")

    def authenticate(self, token: str) -> Grant | None:
        if not TOKEN.fullmatch(token):
            return None
        with database(self.path) as db:
            db.execute("BEGIN")
            self.verify_epoch(db)
            row = db.execute(
                """SELECT system_id, key_id, expires_at FROM client_keys
                   WHERE verifier=? AND revoked_at IS NULL LIMIT 1""",
                (verifier(token),),
            ).fetchone()
            if row and row["expires_at"] > time.time():
                return Grant(**row)
        return None


def init_usage(path: Path) -> None:
    with database(path, "rwc") as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS usage (
                key_id TEXT PRIMARY KEY, last_used INTEGER NOT NULL
            ) WITHOUT ROWID"""
        )


def record_use(path: Path, key_id: str) -> None:
    # One row per issued key. Never persist bearer values, URLs or request headers.
    with database(path, "rw") as db:
        db.execute(
            """INSERT INTO usage (key_id, last_used) VALUES (?, ?)
               ON CONFLICT(key_id) DO UPDATE SET last_used=excluded.last_used
               WHERE last_used < excluded.last_used""",
            (key_id, int(time.time())),
        )


def tls_options() -> dict:
    if not os.environ.get("STOOLS_TLS_CERT") or not os.environ.get("STOOLS_TLS_KEY"):
        raise ValueError("TLS certificate and key are required")
    return {
        "ssl_certfile": os.environ["STOOLS_TLS_CERT"],
        "ssl_keyfile": os.environ["STOOLS_TLS_KEY"],
        "proxy_headers": False,
        "workers": 1,
        "server_header": False,
        "access_log": False,
        "log_level": "warning",
        "ws": "none",
        "http": "h11",
        "h11_max_incomplete_event_size": 16384,
    }
