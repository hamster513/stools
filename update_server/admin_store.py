"""Local-only credential, audit and client key management."""

import os
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError

from .access import KeyStore, database, verifier

PASSWORDS = PasswordHasher(type=Type.ID)
DAY = 86400
OVERLAP = 3600
RECENT_LOGIN = 300


class Conflict(ValueError):
    """The selected key or admin session is no longer current."""


class LoginThrottled(Exception):
    pass


def _audit(db, action, now, system_id=None, key_id=None, previous_id=None):
    db.execute(
        """INSERT INTO audit (at, action, system_id, key_id, previous_id)
           VALUES (?, ?, ?, ?, ?)""",
        (now, action, system_id, key_id, previous_id),
    )
    db.execute(
        "DELETE FROM audit WHERE at < ? OR rowid <= last_insert_rowid() - 10000", (now - 90 * DAY,)
    )


def _validate_account(login: str, password: str) -> str:
    if not login.isprintable() or not 1 <= len(login.strip()) <= 64:
        raise ValueError("Логин должен содержать от 1 до 64 видимых символов.")
    if not 14 <= len(password) <= 256 or not password.strip():
        raise ValueError("Пароль должен содержать от 14 до 256 символов.")
    return PASSWORDS.hash(password)


@dataclass(frozen=True)
class AdminStore:
    admin: Path
    keys: KeyStore
    usage: Path

    @classmethod
    def from_env(cls):
        return cls(
            Path(os.environ["STOOLS_ADMIN_DB"]),
            KeyStore.from_env(),
            Path(os.environ["STOOLS_USAGE_DB"]),
        )

    def _attach(self, db: sqlite3.Connection, mode: str = "rw") -> None:
        uri = f"{self.keys.path.absolute().as_uri()}?mode={mode}"
        db.execute("ATTACH DATABASE ? AS clients", (uri,))
        db.execute("BEGIN IMMEDIATE")

    def _advance(self, db: sqlite3.Connection) -> None:
        # Publish before committing the database. A crash in this interval
        # deliberately blocks access until an offline revoke-all.
        marker = secrets.token_bytes(32)
        db.execute("INSERT OR REPLACE INTO clients.revision VALUES (1, ?)", (marker,))
        with NamedTemporaryFile(dir=self.keys.epoch.parent, delete=False) as temp:
            temp.write(marker)
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp.name, self.keys.epoch)
        directory = os.open(self.keys.epoch.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def init(self, login: str, password: str) -> str:
        password_hash = _validate_account(login, password)
        if self.keys.epoch.exists():
            raise Conflict("Уже есть метка базы ключей.")
        path = secrets.token_urlsafe(24)
        with database(self.admin, "rwc") as db:
            self._attach(db, "rwc")
            db.execute(
                """CREATE TABLE account (
                    id INTEGER PRIMARY KEY CHECK(id=1), login TEXT NOT NULL, password TEXT NOT NULL,
                    path TEXT NOT NULL, generation INTEGER NOT NULL
                )"""
            )
            db.execute(
                "INSERT INTO account VALUES (1, ?, ?, ?, 1)", (login.strip(), password_hash, path)
            )
            db.execute(
                """CREATE TABLE audit (
                    at INTEGER NOT NULL, action TEXT NOT NULL,
                    system_id TEXT, key_id TEXT, previous_id TEXT
                )"""
            )
            db.execute("CREATE INDEX audit_at ON audit(at)")
            db.execute(
                """CREATE TABLE clients.revision (
                    id INTEGER PRIMARY KEY CHECK(id=1), epoch BLOB NOT NULL
                )"""
            )
            db.execute(
                """CREATE TABLE clients.client_keys (
                    key_id TEXT PRIMARY KEY, system_id TEXT NOT NULL, name TEXT NOT NULL,
                    verifier BLOB UNIQUE NOT NULL, created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL, revoked_at INTEGER, replaced_by TEXT
                )"""
            )
            db.execute("CREATE INDEX clients.keys_system ON client_keys(system_id)")
            _audit(db, "init", int(time.time()))
            self._advance(db)
        return path

    def identity(self) -> tuple[str, int]:
        with database(self.admin) as db:
            path, generation = db.execute(
                "SELECT path, generation FROM account WHERE id=1 LIMIT 1"
            ).fetchone()
            return path, generation

    def reset_admin(self, login: str, password: str) -> None:
        password_hash = _validate_account(login, password)
        with database(self.admin, "rw") as db:
            db.execute(
                "UPDATE account SET login=?, password=?, generation=generation+1 WHERE id=1",
                (login.strip(), password_hash),
            )
            _audit(db, "reset_admin", int(time.time()))

    def change_path(self) -> str:
        path = secrets.token_urlsafe(24)
        with database(self.admin, "rw") as db:
            db.execute("UPDATE account SET path=?, generation=generation+1 WHERE id=1", (path,))
            _audit(db, "change_path", int(time.time()))
        return path

    def revoke_all(self) -> None:
        with database(self.admin, "rw") as db:
            self._attach(db)
            now = int(time.time())
            db.execute(
                "UPDATE clients.client_keys SET revoked_at=? WHERE revoked_at IS NULL", (now,)
            )
            db.execute("UPDATE account SET generation=generation+1 WHERE id=1")
            _audit(db, "revoke_all", now)
            self._advance(db)

    def login(self, generation: int, login: str, password: str) -> bool:
        with database(self.admin, "rw") as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            failures = db.execute(
                "SELECT COUNT(*) FROM audit WHERE action='login_failed' AND at > ?", (now - 300,)
            ).fetchone()[0]
            if failures >= 5:
                raise LoginThrottled
            account = db.execute(
                "SELECT login, password, generation FROM account WHERE id=1 LIMIT 1"
            ).fetchone()
            try:
                PASSWORDS.verify(account["password"], password)
                valid = (
                    secrets.compare_digest(account["login"].encode(), login.encode())
                    and generation == account["generation"]
                )
            except VerifyMismatchError:
                valid = False
            _audit(db, "login_ok" if valid else "login_failed", now)
            return valid

    def audit(self, action: str) -> None:
        with database(self.admin, "rw") as db:
            _audit(db, action, int(time.time()))

    def change_key(
        self, generation: int, action: str, *, key_id: str = "", name: str = "", expires_at: int = 0
    ) -> str | None:
        with database(self.admin, "rw") as db:
            self._attach(db)
            self.keys.verify_epoch(db)
            now = int(time.time())
            if (
                generation
                != db.execute("SELECT generation FROM account WHERE id=1 LIMIT 1").fetchone()[0]
            ):
                raise Conflict
            if action != "revoke" and not now < expires_at <= 253402300799:
                raise ValueError("Укажите будущую дату.")
            if action == "issue":
                name = name.strip()
                if not 1 <= len(name) <= 64 or not name.isprintable():
                    raise ValueError("Укажите название системы, до 64 символов.")
                system_id = secrets.token_hex(16)
            elif action in {"revoke", "rotate"}:
                row = db.execute(
                    """SELECT system_id, name, replaced_by, revoked_at, expires_at FROM clients.client_keys
                       WHERE key_id=? LIMIT 1""",
                    (key_id,),
                ).fetchone()
                if row is None:
                    raise Conflict
                system_id, name, successor, revoked, expires = row
                if action == "revoke":
                    if revoked is not None or expires <= now:
                        raise Conflict
                    db.execute(
                        "UPDATE clients.client_keys SET revoked_at=? WHERE key_id=?", (now, key_id)
                    )
                    _audit(db, action, now, system_id, key_id)
                    self._advance(db)
                    return None
                if (
                    successor
                    or db.execute(
                        """SELECT 1 FROM clients.client_keys WHERE system_id=? AND key_id!=?
                       AND revoked_at IS NULL AND expires_at>? LIMIT 1""",
                        (system_id, key_id, now),
                    ).fetchone()
                ):
                    raise Conflict
            else:
                raise ValueError("Неизвестное действие.")

            new_id = secrets.token_hex(8)
            token = secrets.token_urlsafe(32)
            if action == "rotate":
                db.execute(
                    """UPDATE clients.client_keys SET expires_at=min(expires_at, ?), replaced_by=?
                       WHERE key_id=?""",
                    (now + OVERLAP, new_id, key_id),
                )
            db.execute(
                """INSERT INTO clients.client_keys
                   (key_id, system_id, name, verifier, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)""",
                (new_id, system_id, name, verifier(token), now, expires_at),
            )
            _audit(db, action, now, system_id, new_id, key_id or None)
            self._advance(db)
            return token

    def list_keys(self) -> list[dict]:
        now = int(time.time())
        with database(self.keys.path) as db:
            db.execute("BEGIN")
            self.keys.verify_epoch(db)
            rows = [
                dict(row)
                for row in db.execute(
                    """SELECT key_id, system_id, name, created_at, expires_at, revoked_at, replaced_by
                       FROM client_keys ORDER BY (revoked_at IS NULL AND expires_at>?) DESC,
                              created_at DESC, rowid DESC LIMIT 10000""",
                    (now,),
                )
            ]
        try:
            with database(self.usage) as db:
                used = dict(
                    db.execute(
                        "SELECT key_id, last_used FROM usage ORDER BY last_used DESC LIMIT 10000"
                    )
                )
        except (sqlite3.Error, OSError):
            used = {}
        active = set()
        for row in rows:
            last = used.get(row["key_id"])
            row["last_used"] = last if isinstance(last, int) and 0 < last <= 253402300799 else None
            if row["revoked_at"] is not None:
                row["status"] = "revoked"
            elif row["expires_at"] <= now:
                row["status"] = "expired"
            elif row["replaced_by"]:
                row["status"] = "overlap"
                active.add(row["system_id"])
            elif row["expires_at"] <= now + 7 * DAY:
                row["status"] = "warning"
            else:
                row["status"] = "active"
        for row in rows:
            row["rotatable"] = not row["replaced_by"] and row["system_id"] not in active
        return rows
