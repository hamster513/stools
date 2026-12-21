"""OS filters must select the same hosts in the table, bulk actions and exports."""
import datetime as dt

import pytest

from api.modules.assets.core.matching import Observed
from api.modules.assets.models import Asset
from api.modules.assets.services.assets import _legacy_list_assets, apply_observation
from api.modules.assets.services.list_query import Query
from api.modules.assets.services.os_lifecycle_catalog import apply_catalog
from api.modules.assets.services.read_model import ready_generation, refresh
from api.settings import get_settings
from api.timeutil import utcnow


@pytest.fixture
def os_hosts(db_session):
    db = db_session
    now = utcnow()
    hosts = {}
    for name, os_name, version in (
        ("os-a", "rhel", "8.10"), ("os-b", "RHEL", "8.8"), ("os-c", "Windows Server 2019", ""),
        ("os-d", "Debian", "12"), ("os-e", "Ubuntu", "22.04"), ("os-f", "Mac OS X", "14"),
        ("os-g", "unknown", ""), ("os-h", "Cisco IOS XE", ""), ("os-i", "FreeBSD", "14"),
        ("os-j", "Example, OS", ""), ("os-k", "RED OS", ""), ("os-l", "red os", ""),
        ("os-m", "Android", "14"),
    ):
        hosts[name], _ = apply_observation(db, Observed("vm", name, name=name, os=os_name,
                                            seen_at=now, extra={"os_version": version}))
    db.add(Asset(name="empty", name_key="empty"))
    db.add(Asset(name="merged", name_key="merged", os="rhel 8.10", merged_into=hosts["os-a"].id))
    db.commit()
    future = (now.date() + dt.timedelta(days=365)).isoformat()
    soon = (now.date() + dt.timedelta(days=30)).isoformat()
    yesterday = (now.date() - dt.timedelta(days=1)).isoformat()
    sources = []
    for product, cycles in (("rhel", [("8.10", future, None), ("8.8", yesterday, None)]),
                            ("debian", [("12", soon, None)]), ("ubuntu", [("22.04", future, yesterday)])):
        sources.append({"id": product, "source_url": "https://example.test", "error": None, "records": [
            {"product": product, "cycle": cycle, "source_url": "https://example.test", "state": "unknown",
             "standard_until": end, "limited_after": limited, "extension": "none"} for cycle, end, limited in cycles]})
    apply_catalog(db, {"generated_at": now.isoformat(), "sources": sources})
    db.commit()
    refresh(db, now=now)
    db.commit()
    return hosts, now


def test_os_facets_group_case_variants_and_keep_unknown_separate(db_session, os_hosts):
    _, now = os_hosts
    q = Query(db_session, ready_generation(db_session, now))
    total, facets = q.facets()
    assert total == 14
    assert facets["os_type"]["linux"] == 6 and facets["os_type"]["windows"] == 1
    assert facets["os_type"]["unknown"] == 2 and facets["os_type"]["other"] == 1
    assert facets["os_type"]["macos"] == facets["os_type"]["network"] == facets["os_type"]["unix"] == 1
    assert sum(facets["os_type"].values()) == total == sum(facets["os"].values())
    assert facets["os_type"]["mobile"] == 1
    for kind, count in facets["os_type"].items():
        filtered = Query(db_session, ready_generation(db_session, now), os_type=frozenset({kind}))
        assert len(filtered.ids()) == count, kind
    assert facets["os"][""] == 2
    assert [n for label, n in facets["os"].items() if label.lower() == "red os"] == [2]
    assert facets["os_support"] == {"eol": 1, "supported": 1, "limited": 1, "ending": 1, "unknown": 10}
    assert (q.page(q.ids(), now), total, facets) == _legacy_list_assets(db_session, now=now)


@pytest.mark.parametrize("sql_enabled", [True, False])
def test_os_filters_apply_to_list_ids_and_export(os_hosts, client_as, monkeypatch, sql_enabled):
    hosts, _ = os_hosts
    monkeypatch.setattr(get_settings(), "assets_sql_list_enabled", sql_enabled)
    client = client_as({"assets": "read"})
    url = "/api/assets/assets"
    params = [("os_type", "linux"), ("os", "RHEL 8.10"), ("os", "rhel 8.8"), ("os_support", "eol")]
    response = client.get(url, params=params)
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1 and data["items"][0]["id"] == hosts["os-b"].id
    assert data["items"][0]["os_label"] == "RHEL 8.8"
    assert client.get(url + "/ids", params=params).json()["ids"] == [hosts["os-b"].id]
    exported = client.get(url + "/export", params=[*params, ("format", "csv")])
    assert exported.status_code == 200 and "RHEL 8.8" in exported.text and "os-a" not in exported.text
    active = [("os_support", v) for v in ("supported", "limited", "ending")]
    assert client.get(url, params=active).json()["total"] == 3
    assert client.get(url, params={"os": "Example, OS"}).json()["total"] == 1
    assert client.get(url, params={"os": "red os"}).json()["total"] == 2
    assert client.get(url, params={"os": "-"}).json()["total"] == 2
    assert client.get(url, params={"os_type": "bogus"}).status_code == 422
    assert client.get(url, params={"os": "bad\x00"}).status_code == 422
    assert client.get(url, params=[("os_type", "linux"), ("os_type", "windows"), ("os_support", "unknown")]).json()["total"] == 3


def test_os_filter_follows_reimport_even_with_same_major(db_session, os_hosts):
    hosts, now = os_hosts
    db = db_session
    for release in ("12.5", "12.6"):
        asset, _ = apply_observation(db, Observed("vm", "os-d", name="os-d", os="Debian",
                                                 seen_at=now, extra={"os_version": release}))
        db.commit()
        assert asset.id == hosts["os-d"].id
        refresh(db, now=now)
        db.commit()
        generation = ready_generation(db, now)
        q = Query(db, generation, os=frozenset({"Debian " + release}))
        assert q.ids() == [asset.id]
    assert not Query(db, generation, os=frozenset({"Debian 12.5"})).ids()
