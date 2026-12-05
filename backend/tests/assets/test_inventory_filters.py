import datetime as dt

import pytest

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services import assets
from api.modules.assets.services.inventory_filters import FIELDS
from api.modules.assets.services.list_query import Query
from api.modules.assets.services.read_model import ready_generation, refresh
from api.timeutil import utcnow


@pytest.fixture
def inventory_hosts(db_session):
    db = db_session
    now = utcnow()
    hosts = [Asset(name=name, name_key=name) for name in ("inventory-a", "inventory-b", "inventory-absent")]
    db.add_all(hosts)
    db.flush()
    values = dict(zip(FIELDS.values(), ["build-a", "Infra, Core", "On", "PROD", "Doe, Jane", "Smith, John", "DMZ"]))
    def observe(host, key, extra, days=0, gone=False):
        db.add(AssetObservation(asset_id=host.id, source="inventoryfeed", source_key=key,
            seen_at=now - dt.timedelta(days=days), gone_at=now if gone else None, extra=extra))
    observe(hosts[0], "xlsx:a", {"fields": values}, days=2)
    observe(hosts[0], "sql:a", {"rows": [{"CIEbuild": "build-new", "PrimaryRole": "PROD"},
                                         {"CIEbuild": "build-new", "PrimaryRole": "DR"}]}, days=1)
    observe(hosts[0], "xlsx:blank", {"fields": {"CIE build": "  ", "Status": "Off"}})
    observe(hosts[0], "gone:a", {"fields": {"Zone": "ignore-gone"}}, gone=True)
    observe(hosts[1], "xlsx:b", {"fields": {**values, "CIE build": "build-b", "Status": "On", "Primary owner": "unmatched", "Zone": "Office"}})
    merged = Asset(name="hidden", name_key="hidden", merged_into=hosts[0].id)
    db.add(merged)
    db.flush()
    observe(merged, "xlsx:hidden", {"fields": {"Zone": "ignore-merged"}})
    db.commit()
    refresh(db, now=now)
    db.commit()
    return hosts, now


@pytest.mark.parametrize("key,value", [
    ("inventory_cie_build", "build-new"), ("inventory_infrastructure_group", "Infra, Core"),
    ("inventory_status", "Off"), ("inventory_primary_role", "PROD; DR"),
    ("inventory_primary_owner", "Doe, Jane"), ("inventory_secondary_owner", "Smith, John"),
    ("inventory_zone", "DMZ"),
])
def test_inventory_fields_match_overview_and_both_list_paths(db_session, inventory_hosts, key, value):
    hosts, now = inventory_hosts
    options = {"inventory": {key: frozenset([value])}}
    query = Query(db_session, ready_generation(db_session, now), **options)
    expected_ids = [hosts[0].id, hosts[1].id] if key in ("inventory_infrastructure_group", "inventory_secondary_owner") else [hosts[0].id]
    assert query.ids() == expected_ids
    assert (query.page(query.ids(), now), *query.facets()) == assets._legacy_list_assets(db_session, now=now, **options)
    assert assets._legacy_matching_ids(db_session, **options) == expected_ids


def test_inventory_facets_and_and_or_pagination(db_session, inventory_hosts):
    hosts, now = inventory_hosts
    generation = ready_generation(db_session, now)
    query = Query(db_session, generation)
    total, facets = query.facets()
    assert total == 3
    assert facets["inventory"]["inventory_zone"] == {"DMZ": 1, "Office": 1}
    assert facets["inventory"]["inventory_cie_build"] == {"build-new": 1, "build-b": 1}
    options = {"inventory": {"inventory_zone": frozenset(["DMZ", "Office"]), "inventory_status": frozenset(["Off"])} }
    filtered = Query(db_session, generation, **options)
    assert filtered.ids() == [hosts[0].id]
    assert filtered.facets()[0] == 1
    assert filtered.ids(limit=1, offset=1) == []
    assert Query(db_session, generation, q="inventory-b", **options).ids() == []
    assert Query(db_session, generation, inventory={"inventory_cie_build": frozenset(["build-a"])}).ids() == []
    assert Query(db_session, generation, inventory={"inventory_zone": frozenset(["'; --"])}).ids() == []


@pytest.mark.parametrize("sql_enabled", [True, False])
def test_inventory_http_list_ids_export_and_literals(db_session, inventory_hosts, client_as, monkeypatch, sql_enabled):
    from api.settings import get_settings
    monkeypatch.setattr(get_settings(), "assets_sql_list_enabled", sql_enabled)
    hosts, _ = inventory_hosts
    client = client_as({"assets": "read"})
    params = [("inventory_zone", "DMZ"), ("inventory_zone", "Office"), ("inventory_primary_owner", "Doe, Jane")]
    response = client.get("/api/assets/assets", params=params)
    assert response.status_code == 200, response.text
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["id"] == hosts[0].id
    ids = client.get("/api/assets/assets/ids", params=params)
    assert ids.status_code == 200, ids.text
    assert ids.json()["ids"] == [hosts[0].id]
    exported = client.get("/api/assets/assets/export", params=[*params, ("fmt", "csv")])
    assert exported.status_code == 200, exported.text
    assert "inventory-a" in exported.text and "inventory-b" not in exported.text
    assert client.get("/api/assets/assets", params={"inventory_zone": "\x00"}).status_code == 422
    assert client.get("/api/assets/assets", params={"inventory_zone": "z" * 513}).status_code == 422


def test_inventory_latest_tie_and_literal_all(db_session, inventory_hosts):
    hosts, now = inventory_hosts
    db_session.add(AssetObservation(asset_id=hosts[0].id, source="inventoryfeed", source_key="latest",
        seen_at=now, extra={"fields": {"Status": "all", "Primary owner": "-"}}))
    db_session.commit()
    refresh(db_session, now=now)
    db_session.commit()
    query = Query(db_session, ready_generation(db_session, now), inventory={"inventory_status": frozenset(["all"]), "inventory_primary_owner": frozenset(["-"])})
    assert query.ids() == [hosts[0].id]
    assert assets._legacy_matching_ids(db_session, inventory={"inventory_status": frozenset(["Off"])}) == []
