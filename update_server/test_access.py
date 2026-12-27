"""Tests for the isolated key lifecycle and browser-facing admin boundary."""

import re
import shutil
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from . import access, admin, admin_store
from .access import KeyStore, database, init_usage, record_use
from .admin_store import DAY, OVERLAP, AdminStore, Conflict

ORIGIN = "https://127.0.0.1:9443"
PASSWORD = "a local test password"


@pytest.fixture
def store(tmp_path):
    service = AdminStore(
        tmp_path / "admin.db",
        KeyStore(tmp_path / "keys.db", tmp_path / "epoch"),
        tmp_path / "usage.db",
    )
    service.init("owner", PASSWORD)
    init_usage(service.usage)
    return service


def issue(store):
    return store.change_key(1, "issue", name="Контур", expires_at=int(time.time()) + 90 * DAY)


def test_separate_systems_rotation_and_revocation(store, monkeypatch):
    now = int(time.time())
    clock = SimpleNamespace(time=lambda: now)
    monkeypatch.setattr(admin_store, "time", clock)
    monkeypatch.setattr(access, "time", clock)
    a, b = issue(store), issue(store)
    auth = store.keys.authenticate
    first, other = auth(a), auth(b)
    assert first.system_id != other.system_id
    assert first.key_id != other.key_id
    replacement = store.change_key(1, "rotate", key_id=first.key_id, expires_at=now + 5 * DAY)
    second = auth(replacement)
    assert second.system_id == first.system_id and second.key_id != first.key_id
    assert auth(a).expires_at == now + OVERLAP
    for same in (first, second):
        with pytest.raises(Conflict):
            store.change_key(1, "rotate", key_id=same.key_id, expires_at=now + DAY)
    assert {row["status"] for row in store.list_keys()} == {"active", "warning", "overlap"}
    now += OVERLAP
    assert auth(a) is None and auth(replacement) == second and auth(b) == other
    store.change_key(1, "revoke", key_id=second.key_id)
    assert auth(replacement) is None and auth(b) == other
    renewed = store.change_key(1, "rotate", key_id=second.key_id, expires_at=now + DAY)
    assert auth(renewed).system_id == first.system_id
    assert auth(replacement) is None
    now += DAY
    assert auth(renewed) is None and auth(b) == other


def test_restore_disallows_revival_and_recovers_offline(store, tmp_path):
    token = issue(store)
    previous = tmp_path / "old.db"
    shutil.copyfile(store.keys.path, previous)
    store.change_key(1, "revoke", key_id=store.keys.authenticate(token).key_id)
    shutil.copyfile(previous, store.keys.path)
    with pytest.raises(sqlite3.DatabaseError):
        store.keys.authenticate(token)
    with pytest.raises(sqlite3.DatabaseError):
        issue(store)
    store.revoke_all()
    assert store.keys.authenticate(token) is None
    store.keys.epoch.unlink()
    with pytest.raises(OSError):
        store.keys.authenticate(token)
    store.revoke_all()
    assert store.keys.authenticate(token) is None


def csrf(response):
    return re.search(r'name="csrf" value="([^"]+)"', response.text)[1]


def post(client, path, previous, action, **data):
    return client.post(
        path, data={"csrf": csrf(previous), "action": action, **data}, headers={"Origin": ORIGIN}
    )


def login(client, path):
    return post(client, path, client.get(path), "login", login="owner", password=PASSWORD)


def expiry():
    return (datetime.now(UTC) + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M")


def test_panel_one_time_secret_csrf_audit_and_logout(store, caplog):
    path = "/" + store.identity()[0]
    assert len(path) == 33
    with TestClient(admin.create_app(store), base_url=ORIGIN) as client:
        for wrong in ("/", "/docs", "/openapi.json", path + "/", path + "?unknown=1"):
            assert client.get(wrong).status_code == 404
        assert client.get(path, headers={"Host": "invalid.example"}).status_code == 404
        assert client.post("/unknown").status_code == 404
        before = client.get(path)
        initial = client.cookies[admin.COOKIE]
        assert "Вход администратора" in before.text
        assert "Ключи доступа" not in before.text
        for headers in ({}, {"Origin": "https://other.invalid"}, {"Origin": "null"}):
            assert (
                client.post(
                    path, headers=headers, data={"action": "login", "csrf": csrf(before)}
                ).status_code
                == 403
            )
        assert (
            client.post(path, headers={"Origin": ORIGIN}, data={"action": "login"}).status_code
            == 403
        )
        page = post(client, path, before, "login", login="owner", password=PASSWORD)
        signed_in = client.cookies[admin.COOKIE]
        assert signed_in != initial and "Ключи доступа" in page.text
        assert all(
            item in page.headers["set-cookie"].lower()
            for item in ["secure", "httponly", "samesite=strict"]
        )
        issued = post(client, path, page, "issue", name="Имя <test>", expires=expiry())
        assert issued.status_code == 200 and "Имя &lt;test&gt;" in issued.text
        assert issued.headers["cache-control"] == "no-store"
        assert issued.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in issued.headers["content-security-policy"]
        token = re.search(r"<code>([\w-]{43})</code>", issued.text)[1]
        key_id = store.keys.authenticate(token).key_id
        assert post(client, path, page, "issue", name="Копия", expires=expiry()).status_code == 403
        assert len(store.list_keys()) == 1
        record_use(store.usage, key_id)
        keys_page = client.get(path)
        assert token not in keys_page.text and key_id in keys_page.text
        assert store.list_keys()[0]["last_used"]
        assert (
            post(client, path, keys_page, "revoke", key_id=key_id, confirm=key_id).status_code
            == 403
        )
        assert store.keys.authenticate(token)
        confirm = post(client, path, client.get(path), "confirm", key_id=key_id)
        assert "Подтвердить отзыв" in confirm.text and key_id in confirm.text
        revoked = post(client, path, confirm, "revoke", key_id=key_id, confirm=key_id)
        assert "Отозван" in revoked.text and store.keys.authenticate(token) is None
        logout = post(client, path, revoked, "logout")
        assert "Вход администратора" in logout.text
        client.cookies.clear()
        client.cookies.set(admin.COOKIE, signed_in)
        assert "Вход администратора" in client.get(path).text
        with database(store.admin) as db:
            assert (
                db.execute("SELECT password FROM account LIMIT 1")
                .fetchone()[0]
                .startswith("$argon2id$")
            )
            audit = list(db.execute("SELECT action, system_id, key_id FROM audit LIMIT 20"))
            assert {"issue", "revoke", "login_ok", "logout"} <= {row[0] for row in audit}
            assert all(
                value not in str([tuple(row) for row in audit])
                for value in (token, path[1:], PASSWORD)
            )
        for filename in (store.admin, store.keys.path, store.usage):
            assert all(
                value.encode() not in filename.read_bytes()
                for value in (token, PASSWORD, signed_in)
            )
        assert path[1:].encode() not in store.keys.path.read_bytes()
        assert token not in caplog.text and PASSWORD not in caplog.text


def test_login_rate_limit_is_persistent_and_key_is_not_password(store):
    path = "/" + store.identity()[0]
    token = issue(store)
    with TestClient(admin.create_app(store), base_url=ORIGIN) as client:
        page = client.get(path)
        for i in range(5):
            page = post(
                client, path, page, "login", login="other" if i % 2 else "owner", password=token
            )
            assert page.status_code == 401 and "Войти не удалось" in page.text
    with TestClient(admin.create_app(store), base_url=ORIGIN) as client:
        assert login(client, path).status_code == 429


def test_timeouts_local_recovery_and_live_path_change(store, monkeypatch):
    path = "/" + store.identity()[0]
    now = 0
    monkeypatch.setattr(admin, "time", SimpleNamespace(monotonic=lambda: now))
    with TestClient(admin.create_app(store), base_url=ORIGIN) as client:
        page = login(client, path)
        now += admin.RECENT_LOGIN
        expired = post(client, path, page, "issue", name="Система", expires=expiry())
        assert "войдите ещё раз" in expired.text and not store.list_keys()
        assert "Ключи доступа" in login(client, path).text
        now += admin.IDLE
        assert "Вход администратора" in client.get(path).text
        assert "Ключи доступа" in login(client, path).text
        new_path = "/" + store.change_path()
        assert client.get(path).status_code == 404
        assert "Вход администратора" in client.get(new_path).text
        assert "Ключи доступа" in login(client, new_path).text
        store.reset_admin("owner", "new local password")
        assert "Вход администратора" in client.get(new_path).text
        assert login(client, new_path).status_code == 401
