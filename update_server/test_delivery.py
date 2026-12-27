"""Public access surface, quotas and immutable range support."""

import base64
import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient

from . import access
from .access import KeyStore, iso_time
from .admin_store import DAY, AdminStore
from .delivery import Caps, Quotas, Throttled, create_app

ROOT = "https://updates.invalid:8443"
CATALOG = "/v1/catalog"
CONTENT = b"immutable data"
SHA = hashlib.sha256(CONTENT).hexdigest()
OBJECT = f"/v1/packages/{SHA}"


def auth(token, **headers):
    return {"Authorization": f"Bearer {token}", **headers}


@pytest.fixture
def service(tmp_path):
    store = AdminStore(
        tmp_path / "admin.db",
        KeyStore(tmp_path / "keys.db", tmp_path / "epoch"),
        tmp_path / "usage.db",
    )
    store.init("owner", "a local test password")
    root = tmp_path / "published"
    (root / "objects").mkdir(parents=True)
    (root / "objects" / SHA).write_bytes(CONTENT)
    payload = json.dumps({"datasets": {"test": [{"sha256": SHA}]}}).encode()
    envelope = {"payload": base64.b64encode(payload).decode(), "signature": "dGVzdA=="}
    (root / "catalog.json").write_text(json.dumps(envelope))
    a, b = [
        store.change_key(1, "issue", name=name, expires_at=int(time.time()) + DAY)
        for name in ("a", "b")
    ]
    return root, store, a, b


def client_for(service, caps=None):
    root, store, *_ = service
    return TestClient(create_app(root, store.keys, store.usage, caps or Caps()), base_url=ROOT)


def test_authenticated_ranges_and_head(service):
    root, store, a, b = service
    with client_for(service) as client:
        for path in (CATALOG, OBJECT):
            for method in (client.get, client.head):
                assert method(path, headers={"Range": "bytes=0-"}).status_code == 401
                assert method(path, headers=auth("invalid")).status_code == 401
        assert client.get(OBJECT, headers=[("Authorization", "Bearer " + a)] * 2).status_code == 401
        raw = client.get(CATALOG, headers=auth(a))
        assert raw.content == (root / "catalog.json").read_bytes()
        assert raw.headers["X-Key-Expires-At"] == iso_time(store.keys.authenticate(a).expires_at)
        assert client.get(OBJECT, headers=auth(b)).content == CONTENT
        response = client.head(OBJECT, headers=auth(a))
        assert response.status_code == 200 and not response.content
        assert response.headers["etag"] == f'"{SHA}"'
        assert int(response.headers["content-length"]) == len(CONTENT)
        assert response.headers["accept-ranges"] == "bytes"
        ranges = [
            ("0-2", CONTENT[:3]),
            ("2-", CONTENT[2:]),
            ("-4", CONTENT[-4:]),
            ("3-999", CONTENT[3:]),
        ]
        for spec, expected in ranges:
            partial = client.get(OBJECT, headers=auth(a, Range=f"bytes={spec}"))
            assert partial.status_code == 206 and partial.content == expected
            assert partial.headers["content-range"].endswith("/14")
        for spec in ("-0", "0-2,4-6", "5-2", "999-", "-", "invalid"):
            invalid = client.get(OBJECT, headers=auth(a, Range=f"bytes={spec}"))
            assert invalid.status_code == 416 and invalid.headers["content-range"] == "bytes */14"
        stale = client.get(OBJECT, headers={**auth(a, Range="bytes=2-"), "If-Range": '"old"'})
        assert stale.status_code == 200 and stale.content == CONTENT
        assert all(row["last_used"] for row in store.list_keys())


def test_no_extra_routes_unpublished_files_or_symlinks(service):
    root, store, a, _ = service
    path = "/v1/packages/"
    (root / "objects" / ("b" * 64)).write_bytes(b"staged")
    with client_for(service) as client:
        client.headers.update(auth(a))
        for hidden in (
            "/",
            "/docs",
            "/openapi.json",
            "/metrics",
            "/admin",
            "/" + store.identity()[0],
            "/v1/catalog/",
            path,
            path + SHA.upper(),
            path + "b" * 64,
            path + "%2e%2e%2fkeys.db",
        ):
            assert client.get(hidden).status_code == 404
        assert client.post(CATALOG).status_code == 405
        assert client.get(CATALOG + "?unneeded=true").status_code == 400
        assert client.get(path + "%" + format(ord(SHA[0]), "x") + SHA[1:]).status_code == 400
        (root / "objects" / SHA).unlink()
        (root / "objects" / SHA).symlink_to(store.keys.path)
        assert client.get(OBJECT).status_code == 503
        (root / "catalog.json").write_text("not a JSON envelope")
        assert client.get(OBJECT).status_code == 503


def test_rechecks_auth_for_restarts_revocation_and_store_failure(service):
    _, store, a, b = service
    with client_for(service) as client:
        assert client.get(OBJECT, headers=auth(a)).status_code == 200
        store.change_key(1, "revoke", key_id=store.keys.authenticate(a).key_id)
        assert client.head(CATALOG, headers=auth(a)).status_code == 401
        assert client.get(OBJECT, headers=auth(a, Range="bytes=3-")).status_code == 401
        assert client.get(OBJECT, headers=auth(b)).status_code == 200
    with client_for(service) as client:
        assert client.get(OBJECT, headers=auth(a)).status_code == 401
        assert client.get(OBJECT, headers=auth(b)).status_code == 200
        store.keys.path.unlink()
        assert client.get(OBJECT, headers=auth(b)).status_code == 503
        assert not store.keys.path.exists()


def test_expiry_boundary_includes_resume(service, monkeypatch):
    _, store, a, _ = service
    expires = store.keys.authenticate(a).expires_at
    monkeypatch.setattr(access, "time", type("Clock", (), {"time": lambda: expires}))
    with client_for(service) as client:
        assert client.head(CATALOG, headers=auth(a)).status_code == 401
        assert client.get(OBJECT, headers=auth(a, Range="bytes=1-")).status_code == 401


def test_system_quotas_survive_rotation_and_leave_capacity_for_others(service):
    _, store, a, b = service
    with client_for(service, Caps(requests=(10, 5, 1))) as client:
        assert client.get(CATALOG, headers=auth(a)).status_code == 200
        new = store.change_key(
            1, "rotate", key_id=store.keys.authenticate(a).key_id, expires_at=int(time.time()) + DAY
        )
        assert client.get(OBJECT, headers=auth(new)).status_code == 429
        assert client.get(OBJECT, headers=auth(b)).status_code == 200
    with client_for(service, Caps(hourly_bytes=(100, 50, len(CONTENT)))) as client:
        assert client.get(OBJECT, headers=auth(a)).status_code == 200
        assert client.get(OBJECT, headers=auth(new, Range="bytes=0-1")).status_code == 429
        assert client.get(OBJECT, headers=auth(b)).status_code == 200


def test_ip_failures_cannot_be_bypassed_by_forwarded_headers(service):
    with client_for(service, Caps(failures=(3, 1))) as client:
        assert client.get(CATALOG).status_code == 401
        assert client.get(CATALOG, headers={"X-Forwarded-For": "192.0.2.1"}).status_code == 429


def test_concurrency_is_bounded_and_released():
    quotas = Quotas(Caps(simultaneous=(3, 2, 1)))
    with quotas.slots((0, ""), (1, "ip")), quotas.slots((2, "one")):
        with pytest.raises(Throttled), quotas.slots((2, "one")):
            pytest.fail("overlapping streams for one system")
        with (
            quotas.slots((0, ""), (1, "ip")),
            quotas.slots((2, "two")),
            pytest.raises(Throttled),
            quotas.slots((1, "ip")),
        ):
            pytest.fail("exceeded peer cap")
    assert not quotas.simultaneous


def test_catalog_cache_drops_removed_and_unpublished_objects(service):
    root, _, a, _ = service
    with client_for(service) as client:
        client.headers.update(auth(a))
        assert client.get(OBJECT).status_code == 200
        empty = {"payload": base64.b64encode(b'{"datasets":{}}').decode(), "signature": "dGVzdA=="}
        staged = root / "next"
        staged.write_text(json.dumps(empty))
        staged.replace(root / "catalog.json")
        assert client.get(OBJECT).status_code == 404
        (root / "catalog.json").unlink()
        assert client.get(OBJECT).status_code == 503
        assert client.get(CATALOG).status_code == 503
