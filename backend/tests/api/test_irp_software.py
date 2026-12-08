from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from api.modules.assets.models import Asset, AssetObservation
from api.modules.ksc.models import KscConnection, KscHost, KscServer, KscSnapshot
from api.modules.ksc.services.software import store_inventory

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _request(*, vendor="example", **options):
    from api.routers.irp_software import AssetSearchRequest

    version = {key: options.pop(key) for key in ("version_op", "version_value") if key in options}
    return AssetSearchRequest.model_validate({
        "software": {"vendor_key": vendor, "product_key": "widget", **version},
        **options,
    })


def _search(db, *, scopes=("software",), **options):
    from api.routers.irp_software import search_assets

    return search_assets(db, _request(**options), scopes)


def _link(db, server, host, asset, *, gone=False):
    db.add(AssetObservation(
        source="ksc",
        source_key=f"{server.id}:{host}",
        asset_id=asset.id,
        seen_at=NOW,
        gone_at=NOW if gone else None,
    ))


def _snapshot(db, server, hosts, *, day=0, source="file"):
    snapshot = KscSnapshot(
        server_id=server.id,
        collected_at=NOW + timedelta(days=day),
        source=source,
        hosts=len(hosts),
        analyzer_version="test",
    )
    db.add(snapshot)
    db.flush()
    for host in hosts:
        db.add(KscHost(snapshot_id=snapshot.id, host_id=host, name=host))
    entries = {
        host: {"status": "complete", "items": [
            {
                "DisplayName": "Widget",
                "DisplayVersion": item[0] if isinstance(item, tuple) else item,
                "Publisher": item[1] if isinstance(item, tuple) else "Example",
            }
            for item in versions
        ]} if versions is not None else {"status": "error", "error": "private KSC error"}
        for host, versions in hosts.items()
    }
    store_inventory(db, snapshot, SimpleNamespace(
        hosts=[SimpleNamespace(host_id=host, name=host, os="") for host in hosts],
        export=SimpleNamespace(host_inventory=entries),
    ))
    db.flush()
    return snapshot


@pytest.mark.parametrize("options", [
    {"limit": 201}, {"limit": 0}, {"limit": True}, {"offset": -1},
    {"vendor": 2}, {"vendor": "x" * 513},
    {"version_op": "eq"}, {"version_value": "1"},
    {"version_op": "eq", "version_value": "2024 R2"},
    {"version_op": "eq", "version_value": "1.2.3-4ubuntu5"},
    {"version_op": "eq", "version_value": "1" * 513},
])
def test_asset_search_rejects_invalid_input(options):
    with pytest.raises(ValidationError):
        _request(**options)


def test_asset_search_without_software_scope_never_reads_data():
    class Unreadable:
        def __getattr__(self, name):
            pytest.fail(f"unexpected DB access: {name}")

    result = _search(Unreadable(), scopes=("owners",))
    assert result.model_dump() == {
        "contract_version": "1.1", "status": "not_configured", "total": None,
        "truncated": False, "uncomparable_total": None, "unresolved_total": None,
        "results": [], "error": None,
    }


def test_asset_search_deduplicates_and_paginates_canonical_assets(db_session, monkeypatch):
    from api.routers import irp_software

    db = db_session
    first = Asset(name="shared", fqdn="shared.example", ip="192.0.2.8", note="private note")
    second = Asset(name="shared")
    merged = Asset(name="merged")
    east, west = KscServer(name="east"), KscServer(name="west")
    db.add_all([first, second, merged, east, west])
    db.flush()
    merged.merged_into = first.id
    _link(db, east, "one", first)
    _link(db, west, "one", first)
    _link(db, east, "two", second)
    _link(db, west, "gone", first, gone=True)
    _link(db, east, "merged", merged)
    _snapshot(db, east, {"one": ["0.1"]}, day=-1)
    _snapshot(db, east, {"one": ["2.9", "2.10", "2024 R2"], "two": ["2.9"], "merged": ["2.9"]})
    _snapshot(db, west, {
        "one": ["2.9", "02.010.0"],
        "gone": ["2.9"],
        "unlinked": ["2.9", "2.8"],
        "foreign": [("2.10", "")],
    }, day=1)

    def unexpected_owner_read(*args):
        pytest.fail("owner resolver called without owners scope")

    monkeypatch.setattr(irp_software, "owners_for_assets", unexpected_owner_read)
    result = _search(db, limit=1, version_op="lt", version_value=" 2.10 ")
    assert (result.status, result.total, result.truncated) == ("ok", 2, True)
    assert (result.uncomparable_total, result.unresolved_total) == (1, 2)
    row = result.results[0].model_dump()
    assert row["asset"] == {
        "id": str(first.id), "name": "shared", "fqdn": "shared.example", "ip": "192.0.2.8",
    }
    assert row["software"] == {
        "vendor_key": "example", "product_key": "widget",
        "versions": [{"version": "2.9", "observed_at": NOW + timedelta(days=1)}],
        "truncated": False,
    }
    assert row["observed_at"] == NOW + timedelta(days=1)
    assert row["owners"] == []

    next_page = _search(db, limit=1, offset=1)
    assert (next_page.total, next_page.truncated, next_page.uncomparable_total) == (2, False, 0)
    assert next_page.results[0].asset.id == str(second.id)
    empty_page = _search(db, limit=1, offset=10**30)
    assert (empty_page.total, empty_page.truncated, empty_page.results) == (2, False, [])

    equal = _search(db, version_op="eq", version_value="2.10")
    assert {item.version for item in equal.results[0].software.versions} == {"2.10", "02.010.0"}
    unknown_vendor = _search(db, vendor="")
    assert (unknown_vendor.total, unknown_vendor.unresolved_total) == (0, 1)
    assert _search(db, vendor="exam").unresolved_total == 0


def test_asset_search_limits_versions_and_keeps_latest_matching_observation(db_session):
    db = db_session
    server, asset = KscServer(name="ksc"), Asset(name="host")
    db.add_all([server, asset])
    db.flush()
    _link(db, server, "host", asset)
    _snapshot(db, server, {"host": [str(number) for number in range(24)]})

    result = _search(db, version_op="gt", version_value="0")
    assert (result.status, result.total) == ("ok", 1)
    row = result.results[0]
    assert row.software.truncated
    assert len(row.software.versions) == 20
    assert all(item.observed_at == NOW for item in row.software.versions)
    assert row.observed_at == NOW


def test_asset_search_distinguishes_empty_latest_and_failed_sources(db_session):
    db = db_session
    assert _search(db).status == "error"

    server, other, asset = KscServer(name="ksc"), KscServer(name="other"), Asset(name="host")
    db.add_all([server, other, asset])
    db.flush()
    _link(db, server, "host", asset)
    _snapshot(db, server, {"host": ["2.9"]}, day=-1)
    _snapshot(db, other, {"other": []})
    assert _search(db).total == 1

    _snapshot(db, server, {"host": []})
    empty = _search(db)
    assert (empty.status, empty.total, empty.results) == ("ok", 0, [])

    _snapshot(db, server, {}, day=1)
    assert _search(db).total == 0

    _snapshot(db, server, {"host": None}, day=2)
    failed = _search(db)
    assert (failed.status, failed.total, failed.results) == ("error", None, [])
    assert (failed.uncomparable_total, failed.unresolved_total, failed.truncated) == (None, None, False)
    assert failed.error and "private KSC error" not in failed.error


def test_asset_search_reads_owners_only_for_the_page_and_fails_safely(db_session, monkeypatch):
    from api.routers import irp_software
    from api.routers.irp_owners import OwnerDataError
    from tests.api.test_irp_owners import _link as link_owner
    from tests.api.test_irp_owners import _observation, _user

    db = db_session
    server, first, second = KscServer(name="ksc"), Asset(name="first"), Asset(name="second")
    db.add_all([server, first, second])
    db.flush()
    _link(db, server, "first", first)
    _link(db, server, "second", second)
    _snapshot(db, server, {"first": ["2.9"], "second": ["2.9"]})
    owner = _user(db, "alice", ad=False)
    manager = _user(db, "manager", ad=False)
    _observation(db, owner, department="Engineering", manager="CN=Manager")
    _observation(db, manager, dn="CN=Manager")
    link_owner(db, second, owner)
    db.flush()
    calls = []
    real_resolve = irp_software.owners_for_assets

    def resolve(db, asset_ids):
        calls.append(list(asset_ids))
        return real_resolve(db, asset_ids)

    monkeypatch.setattr(irp_software, "owners_for_assets", resolve)
    result = _search(db, scopes=("software", "owners"), limit=1, offset=1)
    assert result.model_dump()["results"][0]["owners"] == [{
        "id": str(owner.id), "login": "alice", "unit": "Engineering",
        "manager": {"id": str(manager.id), "login": "manager"},
    }]
    assert calls == [[second.id]]

    def fail(*args):
        raise OwnerDataError("private owner details")

    monkeypatch.setattr(irp_software, "owners_for_assets", fail)
    result = _search(db, scopes=("software", "owners"))
    assert (result.status, result.total, result.results) == ("error", None, [])
    assert result.error and "private owner details" not in result.error


def test_asset_search_requires_online_snapshot_for_saved_connection(db_session):
    db = db_session
    server, connection = KscServer(name="ksc"), KscConnection(host="ksc.example")
    db.add_all([server, connection])
    db.flush()
    _snapshot(db, server, {"host": []})

    assert _search(db).status == "error"

    connection.server_id = server.id
    db.flush()
    assert _search(db).status == "error"

    _snapshot(db, server, {"host": []}, day=1, source="online")
    result = _search(db)
    assert (result.status, result.total) == ("ok", 0)


def test_asset_search_ignores_server_left_after_last_snapshot_deletion(db_session):
    db = db_session
    current, retired = KscServer(name="current"), KscServer(name="retired")
    db.add_all([current, retired])
    db.flush()
    _snapshot(db, current, {"host": []})
    old = _snapshot(db, retired, {"old": ["2.9"]})
    db.delete(old)
    db.flush()

    result = _search(db)
    assert (result.status, result.total, result.unresolved_total) == ("ok", 0, 0)


def test_asset_search_follows_live_link_through_merged_assets(db_session):
    db = db_session
    server = KscServer(name="ksc")
    old, intermediate, active = Asset(name="old"), Asset(name="intermediate"), Asset(name="active")
    db.add_all([server, old, intermediate, active])
    db.flush()
    old.merged_into = intermediate.id
    intermediate.merged_into = active.id
    _link(db, server, "host", old)
    _snapshot(db, server, {"host": ["2.9"]})

    result = _search(db)
    assert (result.status, result.total, result.unresolved_total) == ("ok", 1, 0)
    assert result.results[0].asset.id == str(active.id)
