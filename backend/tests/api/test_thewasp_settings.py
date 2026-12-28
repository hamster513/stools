"""Administrative settings and service requests share the same running STools app."""
import json

import pytest
from sqlalchemy import select

from api.crypto import decrypt
from api.db.models import AppSetting, AuditEvent
from api.modules.assets.models import Asset
from api.modules.ksc.models import KscServer, KscSnapshot
from api.timeutil import utcnow

PATH = "/api/settings/thewasp"
GENERATE = PATH + "/generate"
BASE = "/api/integrations/irp/v1/"
ORIGINAL = "synthetic-previous-bearer"
MANUAL = "synthetic-manual-bearer"
DATA = {"entities": [{"kind": "host", "value": "synthetic.invalid"}], "sources": ["assets"]}
METHODS = {
    "enrichment": DATA, "asset-owners": {"hosts": ["synthetic.invalid"]},
    "asset-search": {"software": {"vendor_key": "", "product_key": "openssl"}},
    "vm-findings": {"limit": 1}, "vm-finding-details": {},
}


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(autouse=True)
def service_env(monkeypatch):
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", ORIGINAL)
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "assets, vm,assets")


def test_only_platform_admin_can_manage_access(client, client_as):
    for caller, code in [(client, 401), (client_as({"platform": "read"}), 403),
                         (client_as({"irp": "admin", "platform": "write"}), 403)]:
        for method, url in [("GET", PATH), ("PUT", PATH), ("POST", GENERATE)]:
            response = caller.request(method, url, json={})
            assert response.status_code == code
            assert ORIGINAL not in response.text
    admin = client_as("admin")
    assert admin.get(PATH).status_code == 200
    assert admin.post(GENERATE, headers={"Origin": "https://other.invalid"}, json={}).status_code == 403


def test_import_and_empty_scopes(auth_client, db_session, monkeypatch):
    admin = auth_client
    view = admin.get(PATH)
    assert view.status_code == 200 and view.headers["cache-control"] == "no-store"
    assert ORIGINAL not in view.text and view.json()["source"] == "environment"
    assert set(view.json()["scopes"]) == {"assets", "vm"}
    assert view.json()["has_token"] and view.json()["token_changed_at"] is None
    assert db_session.get(AppSetting, "thewasp") is None
    form = {"revision": view.json()["revision"], "scopes": [], "token": ""}
    result = admin.put(PATH, json=form)
    assert result.status_code == 200 and result.json()["source"] == "database"
    assert result.json()["token_changed_at"] is None
    raw = db_session.get(AppSetting, "thewasp").value_json
    assert ORIGINAL not in raw and decrypt(json.loads(raw)["token"]) == ORIGINAL
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", MANUAL)
    assert admin.post(BASE + "enrichment", json=DATA, headers=bearer(MANUAL)).status_code == 401
    assert admin.post(BASE + "enrichment", json=DATA, headers=bearer(ORIGINAL)).json()["results"][0]["status"] == "not_configured"
    assert admin.put(PATH, json=form).status_code == 409


def test_manual_generation_and_service_contract(auth_client, db_session, caplog):
    server = KscServer(name="synthetic-inventory")
    db_session.add_all([Asset(name="APP-07", name_key="app-07"), server])
    db_session.flush()
    db_session.add(KscSnapshot(server_id=server.id, source="file", collected_at=utcnow(),
                               hosts=0, analyzer_version="test", catalog_inventory_count=0))
    db_session.commit()
    c = auth_client
    view = c.get(PATH).json()
    assert set(view["available_scopes"]) == {
        "assets", "accounts", "av", "vm", "attack", "owners", "exposure", "software", "vm_findings",
        "siem_coverage", "network_path", "firewall_access",
    }
    updated = c.put(PATH, json={"revision": view["revision"], "scopes": ["assets", "owners"], "token": MANUAL})
    assert updated.status_code == 200 and MANUAL not in updated.text
    changed = updated.json()["token_changed_at"]
    assert changed
    for route in ["enrichment", "asset-owners"]:
        response = c.post(BASE + route, headers=bearer(MANUAL), json=METHODS[route])
        assert response.status_code == 200 and response.json()["results"][0]["status"] == "not_found"
    known = {"entities": [{"kind": "host", "value": "APP-07"}], "sources": ["assets"]}
    hit = c.post(BASE + "enrichment", headers=bearer(MANUAL), json=known)
    assert hit.json()["results"][0]["status"] == "ok"
    preserved = c.put(PATH, json={"revision": updated.json()["revision"], "scopes": ["software"]})
    assert preserved.json()["token_changed_at"] == changed
    assert c.post(BASE + "asset-search", json=METHODS["asset-search"], headers=bearer(MANUAL)).json()["status"] == "ok"
    request = {"revision": preserved.json()["revision"], "scopes": []}
    result = c.post(GENERATE, json=request)
    assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
    secret = result.json()["token"]
    assert len(secret) >= 32 and result.json()["token_changed_at"] != changed
    assert c.post(GENERATE, json=request).status_code == 409
    for route, payload in METHODS.items():
        for old in (ORIGINAL, MANUAL):
            assert c.post(BASE + route, content=b"{", headers=bearer(old)).status_code == 401
        r = c.post(BASE + route, json=payload, headers=bearer(secret))
        if route.startswith("vm-"):
            assert r.status_code == 403 and r.json()["detail"] == "vm_findings_scope_required"
        else:
            assert r.status_code == 200 and "not_configured" in r.text
    for route in ("session", "users"):
        assert c.get(BASE + route).status_code == 200
    audit = db_session.scalars(select(AuditEvent).where(AuditEvent.path.startswith(PATH))).all()
    assert any(e.login and e.at and "токен заменён" in (e.summary or "") for e in audit)
    assert any("owners" in (e.summary or "") and "отозваны" in e.summary for e in audit)
    raw = db_session.get(AppSetting, "thewasp", populate_existing=True).value_json
    reread = c.get(PATH)
    assert "token" not in reread.json()
    for value in (ORIGINAL, MANUAL, secret):
        assert value not in raw + caplog.text + reread.text + str([e.summary for e in audit])


def test_invalid_form_and_encryption_failure_never_fall_back(auth_client, db_session, caplog, monkeypatch):
    from api import irp_config

    c = auth_client
    change = {"revision": c.get(PATH).json()["revision"], "scopes": ["av"], "token": MANUAL}
    for invalid in [{"scopes": [MANUAL]}, {"token": [MANUAL]}, {"token": MANUAL + "\n"},
                    {"token": MANUAL * 250}, {"unexpected": MANUAL}, {MANUAL: "unexpected"}]:
        r = c.put(PATH, json={**change, **invalid})
        assert r.status_code == 422 and MANUAL not in r.text
    assert c.post(GENERATE, json=change).status_code == 422
    with monkeypatch.context() as mp:
        mp.setattr(irp_config, "encrypt", lambda token: token)
        assert c.put(PATH, json=change).status_code == 503
        assert db_session.get(AppSetting, "thewasp") is None
    assert c.put(PATH, json=change).status_code == 200
    row = db_session.get(AppSetting, "thewasp", populate_existing=True)
    data = json.loads(row.value_json)
    data["token"] = "enc:v1:bad-ciphertext"
    row.value_json = json.dumps(data)
    db_session.commit()
    assert c.get(PATH).status_code == 503
    for value in (ORIGINAL, MANUAL):
        r = c.post(BASE + "enrichment", headers=bearer(value), json=DATA)
        assert r.status_code == 503 and value not in r.text + caplog.text
    assert c.get(BASE + "session").status_code == 200


def test_empty_environment_and_concurrent_generation(auth_client, client_as, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", "")
    c = auth_client
    view = c.get(PATH).json()
    assert not view["has_token"] and view["source"] == "environment"
    assert c.post(BASE + "enrichment", json=DATA, headers=bearer(MANUAL)).status_code == 503
    other = client_as("admin")
    body = {"revision": view["revision"], "scopes": ["assets"]}
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda caller: caller.post(GENERATE, json=body), [c, other]))
    assert sorted(result.status_code for result in results) == [200, 409]
    token = next(r.json()["token"] for r in results if r.status_code == 200)
    assert c.post(BASE + "enrichment", json=DATA, headers=bearer(token)).status_code == 200
