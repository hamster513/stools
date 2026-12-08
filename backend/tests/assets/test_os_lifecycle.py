import datetime as dt

import pytest
from sqlalchemy import select

from api.modules.assets.core.lifecycle_identity import identify, inventory_identity, release_aliases
from api.modules.assets.core.matching import Observed
from api.modules.assets.models import Asset, AssetObservation, LifecycleIdentity
from api.modules.assets.services.assets import _legacy_list_assets, apply_observation
from api.modules.assets.services.list_query import Query
from api.modules.assets.services.os_lifecycle import (
    eol_asset_ids,
    lifecycle_detail,
    set_entitlement,
)
from api.modules.assets.services.os_lifecycle_catalog import apply_catalog, catalog_status
from api.modules.assets.services.read_model import ready_generation, refresh


@pytest.mark.parametrize(("label", "expected"), [
    ("CentOS Linux 7.9.2009 (Core)", ("centos", "7")),
    ("CentOS Stream 9", ("centos-stream", "9")),
    ("РЕД ОС 7.3.4", ("redos", "7.3")),
    ("RED OS 8.0", ("redos", "8")),
    ("Astra Linux Special Edition 1.7.6", ("astra", "se/1.7")),
    ("Astra Linux Special Edition 1.7 РУСБ.10015-01", ("astra", "1.7")),
    ("Astra Linux Special Edition 1.7 РУСБ.10015-02", ("", "")),
    ("Oracle Linux 8 compatible with Red Hat Enterprise Linux 8", ("", "")),
    ("Kali Linux (Debian 8)", ("", "")),
    ("CentOS Linux 7 · 9.0", ("", "")),
    ("CentOS Linux 7 · 7.9", ("centos", "7")),
    ("Astra Linux 1.7", ("", "")),
    ("Linux 5.15.0-91-generic", ("", "")),
    ("Windows Server 2012 R2 Standard", ("windows-server", "2012-r2")),
    ("Debian GNU/Linux 12 (bookworm)", ("debian", "12")),
])
def test_distribution_identity(label, expected):
    assert identify(label) == expected


def test_windows_editions_and_builds():
    rows = [('11-24h2-w', '26100'), ('11-24h2-e', '26100'), ('11-24h2-e-lts', '26100'),
            ('10-22h2', '19045')]
    aliases = release_aliases("windows", rows)
    for label, expected in [
        ("Windows 11 Pro 24H2", "11-24h2-w"),
        ("Windows 11 Pro Education 24H2", "11-24h2-w"),
        ("Windows 11 Education 24H2", "11-24h2-e"),
        ("Windows 11 Enterprise LTSC 2024 (26100)", "11-24h2-e-lts"),
        ("Windows 10 Pro · 10.0 (19045)", "10-22h2"),
        ("Windows 11 24H2", None), ("Windows 11 Pro", None),
        ("Windows 11 Pro 24H2 (19045)", None),
    ]:
        assert aliases.get(identify(label)[1]) == expected, label
    servers = release_aliases("windows-server", [("2012-r2", "9600"), ("2022", "20348")])
    assert servers.get(identify("Windows Server 2012 R2 Standard · 10.0.20348")[1]) is None
    assert servers[identify("Windows Server 2022 Standard · 10.0.20348")[1]] == "2022"
    incomplete = release_aliases("windows", [("11-24h2-w", "26100")])
    assert incomplete.get(identify("Windows 11 24H2 (26100)")[1]) is None
    for cycle in ("2019", "1809-sac"):
        assert release_aliases("windows-server", [(cycle, "17763")]).get("build/17763") is None


def test_supplement_generic_windows_only_with_agreeing_inventory():
    vm = Observed("vm", "one", os="Windows 10")
    ad = Observed("ad", "two", os="Windows 10 Pro 22H2")
    product, key, report = inventory_identity([ad, vm])
    assert (product, key) == identify(ad.os) and report["source"] == "ad"
    ad.os = "Windows 11 Pro 22H2"
    assert inventory_identity([ad, vm])[:2] == ("", "")


def snapshot(stamp, records, error=None):
    url = "https://www.debian.org/releases/"
    return {"schema_version": 1, "generated_at": stamp, "sources": [
        {"id": "debian", "source_url": url, "records": [
            {"product": "debian", "cycle": "12", "source_url": url, "state": "unknown", **r} for r in records
        ], "error": error}]}


def test_contract_calendar_and_atomic_updates(db_session):
    db = db_session
    a = Asset(name="linux")
    db.add(a)
    db.flush()
    db.add(LifecycleIdentity(asset_id=a.id, product="debian", key="12"))
    r = {"standard_until": "2025-01-31", "limited_after": "2024-12-31",
         "extended_until": "2025-12-31", "extension": "entitlement"}
    s = snapshot("2025-01-01T00:00:00Z", [r])
    assert apply_catalog(db, s)["status"] == "applied"
    assert apply_catalog(db, s)["status"] == "unchanged"
    def status(day):
        return lifecycle_detail(db, a.id, dt.date.fromisoformat(day))["status"]

    assert status("2024-12-31") == "ending"
    assert status("2025-01-31") == "limited"
    assert status("2025-02-01") == "unknown"
    set_entitlement(db, a.id, "debian", "12", False, None, "tester")
    assert status("2025-02-01") == "eol"
    set_entitlement(db, a.id, "debian", "12", True, dt.date(2025, 6, 30), "tester")
    assert status("2025-06-30") == "limited"
    assert status("2026-01-01") == "eol"
    assert a.id in db.scalars(eol_asset_ids(dt.date(2026, 1, 1))).all()
    assert apply_catalog(db, snapshot("2025-01-03T00:00:00Z", [], "timeout"))["status"] == "failed"
    assert apply_catalog(db, snapshot("2024-01-01T00:00:00Z", [{**r, "standard_until": None}]))["applied"] == 0
    assert catalog_status(db)["total"] == 1
    assert status("2026-01-01") == "eol"
    assert db.scalar(select(Asset.id).where(Asset.id == a.id)) == a.id
    assert apply_catalog(db, snapshot("2025-01-04T00:00:00Z", [{**r, "cycle": "13"}]))["total"] == 1
    withdrawn = lifecycle_detail(db, a.id, dt.date(2026, 1, 1))
    assert withdrawn["status"] == "unknown" and not withdrawn["in_current_catalog"]
    assert withdrawn["source_checked_at"].startswith("2025-01-01")


def test_existing_assets_fast_and_legacy_filter_and_upgrade(db_session):
    db = db_session
    now = dt.datetime.now(dt.UTC)
    a, other = Asset(name="example", name_key="example"), Asset(name="unknown", name_key="unknown")
    db.add_all([a, other])
    db.flush()
    db.add(AssetObservation(asset_id=a.id, source="vm", source_key="example", os="Linux", name=a.name,
                            seen_at=now, extra={"os_name": "Debian GNU/Linux", "os_version": "12.5"}))
    db.commit()
    refresh(db, now=now)
    db.commit()
    generation = ready_generation(db, now)
    assert generation
    apply_catalog(db, snapshot("2025-01-01T00:00:00Z", [
        {"standard_until": "2010-03-01", "extended_until": None, "extension": "none"}]))
    db.commit()
    assert ready_generation(db, now) == generation
    for filters in ({}, {"os_support": frozenset({"eol"})}, {"os_support": frozenset({"unknown"})}):
        q = Query(db, generation, **filters)
        actual = q.page(q.ids(), now), *q.facets()
        assert actual == _legacy_list_assets(db, now=now, **filters)
        if filters:
            assert actual[1] == 1
            assert actual[0][0]["os_support"] in filters["os_support"]
    a, _ = apply_observation(db, Observed("vm", "example", name="example", os="Linux",
                                          extra={"os_name": "Debian GNU/Linux", "os_version": "13"}, seen_at=now))
    db.flush()
    assert a.id not in db.scalars(eol_asset_ids())
    assert lifecycle_detail(db, a.id)["status"] == "unknown"


def test_read_write_permissions_and_contract_bound_to_release(db_session, client_as):
    db = db_session
    a = Asset(name="release-test")
    db.add(a)
    db.flush()
    db.add(LifecycleIdentity(asset_id=a.id, product="debian", key="12"))
    apply_catalog(db, snapshot("2025-01-01T00:00:00Z", [
        {"standard_until": "2010-03-01", "extended_until": "2090-10-01", "extension": "entitlement"}]))
    db.commit()
    path = f"/api/assets/assets/{a.id}"
    read, write = client_as({"assets": "read"}), client_as({"assets": "write"})
    assert read.get(path).json()["os_lifecycle"]["status"] == "unknown"
    payload = {"product": "debian", "cycle": "12", "confirmed": False}
    assert read.put(path + "/os-support", json=payload).status_code == 403
    assert write.put(path + "/os-support", json={**payload, "cycle": "11"}).status_code == 409
    response = write.put(path + "/os-support", json=payload)
    assert response.status_code == 200
    info = response.json()["os_lifecycle"]
    assert info["risk_floor"] == 85 and info["status"] == "eol" and "risk_score" not in info
    both = client_as({"assets": "read", "vm": "read"})
    assert both.get(path).json()["os_lifecycle"]["risk_score"] == 85
    assert read.get("/api/assets/assets", params={"os_support": "eol"}).json()["items"][0]["id"] == a.id
    assert read.get("/api/assets/assets", params={"os_support": "invalid"}).status_code == 422
    assert write.put(path + "/os-support", json={**payload, "confirmed": True}).status_code == 422
    info = write.put(path + "/os-support", json={**payload, "confirmed": None}).json()["os_lifecycle"]
    assert info["status"] == "unknown" and "risk_floor" not in info


def test_missing_version_differs_from_unknown_lifecycle(db_session, client_as):
    db = db_session
    now = dt.datetime.now(dt.UTC)

    def observe(source, name, os_name, version=""):
        host, _ = apply_observation(db, Observed(source, name, name=name, fqdn=name + ".example.test",
                                    os=os_name, extra={"os_version": version}, seen_at=now))
        db.flush()
        return host.id

    blank = observe("vm", "blank", "Linux x86_64")
    reported = observe("vm", "unmapped", "ExampleOS", "17.3")
    fallback = observe("vm", "fallback", "Linux")
    assert observe("ad", "fallback", "Debian", "12.5") == fallback
    gone = observe("vm", "gone", "Linux")
    old = AssetObservation(asset_id=gone, source="ad", source_key="retired", os="Debian 12",
                           seen_at=now, gone_at=now)
    db.add(old)
    db.commit()
    refresh(db, now=now)
    db.commit()
    generation = ready_generation(db, now)
    assert generation
    only_missing = {"os_version_missing": True, "os_support": frozenset({"unknown"})}
    for filters in ({}, only_missing, {**only_missing, "q": "blank"}):
        query = Query(db, generation, **filters)
        assert (query.page(query.ids(), now), *query.facets()) == _legacy_list_assets(db, now=now, **filters)
    filtered = Query(db, generation, **only_missing)
    total, facets = filtered.facets()
    assert set(filtered.ids()) == {blank, gone}
    assert total == facets["os_version_missing"] == 2
    assert set(Query(db, generation).ids()) == {blank, reported, fallback, gone}
    api = client_as({"assets": "read"})
    assert api.get("/api/assets/assets", params={"os_version_missing": True}).json()["total"] == 2
    assert observe("ad", "blank", "Windows 11 Pro 24H2") == blank
    db.commit()
    assert api.get("/api/assets/assets", params={"os_version_missing": True}).json()["total"] == 1
