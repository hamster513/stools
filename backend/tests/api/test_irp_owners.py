"""TheWASP owner and AD contact contracts."""

import pytest
from sqlalchemy import text

from api.main import app
from api.modules.assets.models import (
    Asset,
    AssetObservation,
    AssetUser,
    AssetUserHost,
    AssetUserObservation,
)
from api.timeutil import utcnow

PREFIX = "/api/integrations/irp/v1"
OWNER_PATH = f"{PREFIX}/asset-owners"
TOKEN = "test-owners-service-token"
BEARER = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def call_owners(client, monkeypatch):
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", TOKEN)
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "owners")

    def call(*hosts):
        response = client.post(OWNER_PATH, json={"hosts": hosts}, headers=BEARER)
        assert response.status_code == 200
        body = response.json()
        assert body["contract_version"] == "1.1"
        return body["results"]

    return call


def _asset(db, name, **fields):
    asset = Asset(name=name, name_key=name.lower(), **fields)
    db.add(asset)
    db.flush()
    return asset


def _user(db, sam, *, domain="corp.example", ad=True, gone=False, **fields):
    user = AssetUser(sam=sam, name_key=f"{domain}\\{sam}", domain=domain, **fields)
    db.add(user)
    db.flush()
    if ad:
        _observation(db, user, gone=gone)
    return user


def _observation(db, user, *, gone=False, source_key=None, **data):
    db.add(AssetUserObservation(
        user_id=user.id, source="ad", source_key=source_key or str(user.id), seen_at=utcnow(),
        gone_at=utcnow() if gone else None, data={"sam": user.sam, **data},
    ))


def _inventory(db, asset, **owners):
    db.add(AssetObservation(
        asset_id=asset.id, source="inventoryfeed", source_key=f"xlsx:{asset.name}", seen_at=utcnow(),
        extra={"format": "xlsx", "owners": owners, "raw_row": {"secret": "private workbook row"}},
    ))


def _link(db, asset, user, *, kind="owner", gone=False):
    db.add(AssetUserHost(
        asset_id=asset.id, user_id=user.id, source="ksc", kind=kind,
        seen_at=utcnow(), gone_at=utcnow() if gone else None,
    ))


def test_owner_auth_precedes_json_and_openapi_describes_bearer(client, client_as, monkeypatch):
    operation = app.openapi()["paths"][OWNER_PATH]["post"]
    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/OwnersRequest",
    }
    assert {"HTTPBearer": []} in operation["security"]

    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", "")
    assert client.post(OWNER_PATH, content=b"{").status_code == 401
    assert client.post(OWNER_PATH, content=b"{", headers=BEARER).status_code == 503
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", TOKEN)
    assert client_as("admin").post(OWNER_PATH, json={"hosts": ["app-07"]}).status_code == 401
    assert client.post(OWNER_PATH, content=b"{", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post(OWNER_PATH, content=b"{", headers=BEARER).status_code == 422


def test_owner_input_bounds_and_scope_hide_asset(client, db_session, monkeypatch):
    _asset(db_session, "app-07")
    db_session.commit()
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", TOKEN)
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "assets,software")
    for hosts in ([], ["a"] * 201, [7], [""], [" \t "], ["x" * 256]):
        assert client.post(OWNER_PATH, json={"hosts": hosts}, headers=BEARER).status_code == 422

    hosts = ([" APP-07 ", "app-07", "x" * 255, "a"] * 50)[:200]
    response = client.post(OWNER_PATH, json={"hosts": hosts}, headers=BEARER)
    assert response.status_code == 200
    assert response.json()["results"] == [
        {"host": host, "status": "not_configured", "asset": None, "owners": []} for host in hosts
    ]


def test_owner_priority_limit_safe_contacts_and_host_lookup(db_session, call_owners):
    db = db_session
    asset = _asset(db, "APP-07", fqdn="app-07.corp.example", ip="192.0.2.7",
                   preserved_ips=["2001:db8::7"], note="private asset note")
    manager = _user(db, "mgr", display_name="Manager", ad=False)
    _observation(db, manager, dn="CN=Private Manager,DC=example", mail="mgr@corp.example")
    primary = _user(db, "stale-ksc", display_name="Primary Owner", ad=False)
    _observation(
        db, primary, sam="primary", mail="primary@corp.example", manager="cn=private manager,dc=example",
        department=" IT Operations ",
    )
    merged = _user(db, "legacy", merged_into=primary.id, ad=False)
    secondary = _user(db, "secondary")
    _inventory(db, asset, **{
        "Primary owner": {"status": "matched", "user_id": merged.id, "raw": "private owner input"},
        "Secondary owner": {"status": "matched", "user_id": secondary.id},
    })
    _link(db, asset, primary)
    _link(db, asset, secondary)
    for sam in ("zed", "charlie", "bravo", "delta"):
        _link(db, asset, _user(db, sam))
    db.commit()

    hosts = [" APP-07 ", "2001:0DB8::0007", "aPp-07.CoRp.ExAmPlE", "missing"]
    rows = call_owners(*hosts)
    assert [row["host"] for row in rows] == hosts
    for row in rows[:3]:
        assert row["status"] == "ok"
        assert row["asset"] == {"id": str(asset.id), "name": "APP-07", "fqdn": asset.fqdn, "ip": asset.ip}
        assert [owner["login"] for owner in row["owners"]] == ["primary", "secondary", "bravo", "charlie", "delta"]
        assert row["owners"][0] == {
            "id": str(primary.id), "login": "primary", "name": "Primary Owner", "email": "primary@corp.example",
            "manager": {"id": str(manager.id), "login": "mgr", "name": "Manager", "email": "mgr@corp.example"},
            "unit": "IT Operations",
        }
        assert row["owners"][1]["manager"] is None and row["owners"][1]["unit"] is None
    assert rows[3] == {"host": "missing", "status": "not_found", "asset": None, "owners": []}


def test_owner_rejects_unverified_accounts_and_ambiguous_assets(db_session, call_owners):
    db = db_session
    asset = _asset(db, "app-07")
    for user, kind, gone in [
        (_user(db, "session"), "session", False),
        (_user(db, "gone", gone=True), "owner", False),
        (_user(db, "gone-link"), "owner", True),
        (_user(db, "ksc-only", ad=False), "owner", False),
        (_user(db, "local", local=True, domain=""), "owner", False),
        (_user(db, "имя"), "owner", False),
        (_user(db, "duplicate"), "owner", False),
    ]:
        _link(db, asset, user, kind=kind, gone=gone)
    _user(db, "DUPLICATE", domain="branch.example")
    unmatched = _user(db, "unmatched")
    _inventory(db, asset, **{"Primary owner": {"status": "ambiguous", "user_id": unmatched.id}})
    _asset(db, "shared")
    _asset(db, "SHARED")
    db.commit()

    empty, ambiguous = call_owners("app-07", "shared")
    assert empty["status"] == "no_owner"
    assert empty["asset"]["id"] == str(asset.id)
    assert empty["owners"] == []
    assert ambiguous == {"host": "shared", "status": "ambiguous", "asset": None, "owners": []}


def test_owner_read_errors_are_sanitized_and_later_hosts_still_resolve(db_session, call_owners, monkeypatch):
    from api.routers import irp_owners

    failed = _asset(db_session, "failed")
    corrupt = _asset(db_session, "corrupt")
    _asset(db_session, "app-07")
    _inventory(db_session, corrupt, **{"Primary owner": {"status": "matched", "user_id": "invalid"}})
    db_session.commit()
    original = irp_owners.owners_for_assets

    def owners(db, asset_ids):
        if failed.id in asset_ids:
            db.execute(text("SELECT * FROM unavailable_private_table"))
        return original(db, asset_ids)

    monkeypatch.setattr(irp_owners, "owners_for_assets", owners)
    rows = call_owners("failed", "corrupt", "app-07")
    assert rows[:2] == [{"host": host, "status": "error", "asset": None, "owners": []}
                        for host in ("failed", "corrupt")]
    assert rows[2]["status"] == "no_owner"


def test_non_object_ad_observations_do_not_break_accounts_or_owners(client, db_session, call_owners, monkeypatch):
    db = db_session
    asset = _asset(db, "app")
    valid = _user(db, "valid", ad=False)
    _observation(db, valid, department="Engineering")
    _link(db, asset, valid)

    malformed_users = []
    for index, value in enumerate((None, [{"sam": "embedded"}], "not an object")):
        user = _user(db, f"malformed-{index}", ad=False)
        db.add(AssetUserObservation(
            user_id=user.id, source="ad", source_key=str(user.id), seen_at=utcnow(), data=value,
        ))
        _link(db, asset, user)
        malformed_users.append(user)
    db.commit()

    owner, = call_owners("app")
    assert owner["status"] == "ok"
    assert owner["owners"] == [{"id": str(valid.id), "login": "valid", "unit": "Engineering", "manager": None}]

    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "accounts")
    response = client.post(f"{PREFIX}/enrichment", json={
        "entities": [{"kind": "user", "value": user.sam} for user in [*malformed_users, valid]],
        "sources": ["accounts"],
    }, headers=BEARER)
    assert response.status_code == 200
    rows = response.json()["results"]
    assert [row["status"] for row in rows] == ["ok"] * 4
    for row in rows[:-1]:
        account, = row["data"]["matches"]
        assert account["mail"] is None and account["manager"] is None
        assert account["department"] is None and account["groups"] is None
    assert rows[-1]["data"]["matches"][0]["department"] == "Engineering"


def test_accounts_enrich_ad_contact_and_omit_ambiguous_manager(client, db_session, monkeypatch):
    db = db_session
    user = _user(db, "primary", enabled=True, privileged=True, display_name="Primary", ad=False)
    _observation(
        db, user, mail="primary@corp.example", manager="CN=Manager", unrelated="private AD value",
        title=" Security Engineer ", department="Operations", groups=["CORP\\Domain Admins"],
        groups_truncated=False, privileged_groups=["CORP\\Domain Admins"], privileged_groups_truncated=False,
        password_last_set="2026-09-01T08:00:00+00:00", password_expires_at=None,
        password_never_expires=True, last_logon="2026-12-06T17:40:00+00:00", locked=False,
    )
    manager = _user(db, "manager", display_name="Manager", ad=False)
    _observation(db, manager, dn="cn=manager", mail="manager@corp.example")
    gone = _user(db, "gone-manager", ad=False)
    _observation(db, gone, gone=True, dn="cn=manager")
    local = _user(db, "local", display_name="KSC display", local=True, domain="", ad=False)
    former = _user(db, "former-ad", ad=False)
    _observation(db, former, gone=True, department="Previous department", groups=["Previous group"])
    db.commit()
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", TOKEN)
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "accounts")

    def lookup(sam):
        response = client.post(f"{PREFIX}/enrichment", json={
            "entities": [{"kind": "user", "value": sam}], "sources": ["accounts"],
        }, headers=BEARER)
        assert response.status_code == 200
        match, = response.json()["results"][0]["data"]["matches"]
        return match

    assert lookup(user.sam) == {
        "id": str(user.id), "sam": "primary", "domain": "corp.example", "enabled": True,
        "display_name": "Primary", "mail": "primary@corp.example", "privileged": True,
        "manager": {"id": str(manager.id), "login": "manager", "name": "Manager", "mail": "manager@corp.example"},
        "title": "Security Engineer", "department": "Operations", "groups": ["CORP\\Domain Admins"],
        "groups_truncated": False, "privileged_groups": ["CORP\\Domain Admins"], "privileged_groups_truncated": False,
        "password_last_set": "2026-09-01T08:00:00+00:00", "password_expires_at": None,
        "password_never_expires": True, "last_logon_at": "2026-12-06T17:40:00+00:00", "locked": False,
    }
    local_match = lookup(local.sam)
    assert local_match["id"] == str(local.id)
    assert local_match["display_name"] == "KSC display"
    assert local_match["privileged"] is False
    former_match = lookup(former.sam)
    for field in (
        "mail", "manager", "title", "department", "groups", "groups_truncated", "privileged_groups",
        "privileged_groups_truncated", "password_last_set", "password_expires_at", "password_never_expires",
        "last_logon_at", "locked",
    ):
        assert local_match[field] is None and former_match[field] is None

    duplicate = _user(db, "second-manager", ad=False)
    _observation(db, duplicate, dn="cn=manager")
    db.commit()
    assert lookup(user.sam)["manager"] is None

    _observation(db, duplicate, source_key="second-manager-new", dn="cn=moved-manager")
    db.commit()
    assert lookup(user.sam)["manager"]["id"] == str(manager.id)
