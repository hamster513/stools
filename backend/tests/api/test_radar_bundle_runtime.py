import datetime as dt
import gzip
import json
from uuid import uuid4

import pytest
from fastapi import HTTPException, Request
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from api.db.models import AppSetting
from api.modules.ad.models import AdSnapshot
from api.modules.ad.services.snapshots import snapshot_path
from api.modules.assets.models import (
    Asset,
    AssetExternalDomain,
    AssetExternalDomainIp,
    AssetUser,
    AssetUserHost,
    AssetUserObservation,
    LifecycleAlias,
    LifecycleIdentity,
    LifecycleRelease,
    LifecycleSource,
)
from api.modules.assets.services.os_lifecycle import lifecycle_detail
from api.modules.radar.catalog import nginx_catalog
from api.modules.radar.models import RadarServer, RadarSnapshot
from api.modules.radar.publication_hosts import host_ctes, hosts_by_ip
from api.modules.radar.scanfactory import SNAPSHOT
from api.platform.radar_bundle.runtime import ACTIVE_KEY, active_package, package_session, radar_db
from api.platform.scheduler import PlatformSchedule, tick
from api.platform.sync_queue import service, worker
from tests.ad.mini import DN, DOMAIN_SID, gpo, mini_export, user


@pytest.fixture
def package(db_session):
    package_id = uuid4().hex
    schema = "stools_radar_" + package_id
    engine = db_session.get_bind().engine
    tables = ("app_setting", "radar_nettrace_config", "radar_snapshot", "radar_server", "radar_address_binding",
              "asset", "asset_observation", "asset_group", "asset_group_member", "asset_user",
              "asset_user_host", "asset_user_observation", "asset_host_endpoint", "asset_host_link_member",
              "asset_os_lifecycle_release", "asset_os_lifecycle_alias", "asset_os_lifecycle_entitlement",
              "asset_os_lifecycle_source", "asset_os_lifecycle_identity", "asset_external_domain",
              "asset_external_domain_ip", "asset_external_scan_result",
              "ad_snapshot", "ad_finding", "asset_user_group", "platform_finding_state")
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
            for name in tables:
                conn.exec_driver_sql(f"CREATE TABLE {schema}.{name} (LIKE public.{name} INCLUDING INDEXES)")
            conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, pg_catalog")
            conn.exec_driver_sql("CREATE TABLE _bundle_meta (as_of date NOT NULL)")
            conn.exec_driver_sql("INSERT INTO _bundle_meta VALUES (DATE '2000-01-01')")
            now = dt.datetime.now(dt.UTC)
            with Session(conn) as rows:
                rows.add_all([
                    AppSetting(key=SNAPSHOT, value_json=json.dumps({"ips": ["203.0.113.9"]})),
                    RadarServer(id=1, hostname="proxy.slice.test", latest_snapshot_id=1),
                    RadarSnapshot(id=1, server_id=1, filename="proxy.conf", sha256="", original_encrypted="",
                                  document={"hostname": "proxy.slice.test", "servers": [], "warnings": []}),
                    Asset(id=1, name="edge", name_key="edge", fqdn="edge.slice.test", ip="10.0.0.7"),
                    AssetUser(id=1, sid=user("slice-user", 1001)["sid"], sam="slice-user", display_name="Slice user"),
                    AssetUserHost(id=1, user_id=1, asset_id=1, source="ksc", kind="session", seen_at=now),
                    AssetExternalDomain(name="dns.slice.test", dns={}, sources=[], checked_at=now, verified_at=now),
                    AssetExternalDomainIp(domain="dns.slice.test", address="203.0.113.22"),
                    AssetExternalDomainIp(domain="dns.slice.test", address="203.0.113.9"),
                    AssetUserObservation(id=1, user_id=1, source="ad", source_key=user("slice-user", 1001)["sid"],
                                         seen_at=now, data={"domain_id": 1}),
                    AdSnapshot(id=1, domain_id=1, source="file", collected_at=now),
                ])
                rows.flush()
        db_session.add_all([
            AppSetting(key=ACTIVE_KEY, value_json=json.dumps({"package_id": package_id, "previous": None})),
            AppSetting(key=SNAPSHOT, value_json=json.dumps({"ips": ["192.0.2.15"]})),
            Asset(id=1, name="edge", name_key="edge", fqdn="edge.stand.test", ip="10.0.0.7"),
            AssetUser(id=1, sam="stand-user", display_name="Stand user"),
        ])
        db_session.commit()
        yield package_id
    finally:
        with engine.begin() as conn:
            conn.exec_driver_sql(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


def test_active_radar_uses_stand_permissions_and_never_starts_live_work(package, client_as, db_session, monkeypatch):
    def original_forbidden(*args):
        pytest.fail("Package readers must use the effective stored nginx document")
    monkeypatch.setattr("api.modules.radar.snapshot_document.verified_original", original_forbidden)
    client = client_as({"radar": "admin"})
    assert client.get("/api/radar/context").json() == {"package_id": package}
    assert client.get("/api/radar/scanfactory/hosts").json()["items"] == ["203.0.113.9"]
    assert client.get("/api/radar/scanfactory/hosts", params={"radar_package": "live"}).status_code == 409
    assert client.get("/api/radar/nginx/snapshots/1/original").status_code == 404
    assert client.get("/api/radar/nginx/snapshots/1").json()["hostname"] == "proxy.slice.test"
    for url in ("/api/radar/scanfactory/test", "/api/radar/scanfactory/sync", "/api/radar/nettrace/test"):
        assert client.post(url).status_code == 409
    queue = {"tasks": [{"module": "radar", "kind": "external_domains", "target_id": 0}]}
    assert client.post("/api/settings/sync-runs", json=queue).status_code == 409
    assert client_as({}).get("/api/radar/context").status_code == 403
    with package_session(db_session, package) as reader:
        assert nginx_catalog(reader, {})[0][0]["hostname"] == "proxy.slice.test"
        assert reader.scalar(text("SHOW transaction_read_only")) == "on"
        assert reader.scalar(text("SELECT to_regclass('app_user')")) is None
        with pytest.raises(DBAPIError):
            reader.execute(text("UPDATE app_setting SET value_json='{}'"))
        reader.rollback()
    assert db_session.scalar(text("SHOW transaction_read_only")) == "off"
    assert db_session.get(AppSetting, SNAPSHOT).value_json == json.dumps({"ips": ["192.0.2.15"]})


def test_names_addresses_and_expansion_remain_in_the_selected_dataset(package, client_as, db_session):
    client = client_as({"radar": "read", "assets": "read", "ksc": "read"})
    collision = client.post("/api/search", json={"query": "edge", "kind": "host"}).json()
    assert collision["dossier"]["entity"]["title"] == "edge.stand.test"
    assert collision["matching_radar_package"] == package
    payload = {"query": "edge", "kind": "host", "radar_package": package}
    root = client.post("/api/search", json=payload).json()
    assert root["radar_package"] == package
    assert root["dossier"]["entity"]["title"] == "edge.slice.test"
    target = next(s for s in root["dossier"]["sections"] if s["id"] == "users")["items"][0]["target"]
    assert target["id"] == "user:1" and ("radar_package=" + package) in target["href"]
    nested = client.post("/api/search", json={**payload, "query": target["title"], "kind": "user",
                                               "entity_id": target["id"]}).json()
    assert nested["dossier"]["entity"]["title"] == "Slice user"
    only_radar = client_as({"radar": "read"})
    for query, kind in (("203.0.113.9", "ip"), ("dns.slice.test", "domain"), ("proxy.slice.test", "host")):
        data = only_radar.post("/api/search", json={**payload, "query": query, "kind": kind}).json()
        graph = data["dossier"]["external_access"]
        assert graph["nodes"] and graph["anchors"]
        assert all("radar_package=" + package in n["href"] for n in graph["nodes"])
        if kind == "domain":
            assert {"Адрес DNS", "Наблюдался IP"} <= {edge["label"] for edge in graph["edges"]}
    assert only_radar.post("/api/search", json={**payload, "entity_id": "host:1"}).status_code == 403
    assert client_as({"assets": "read"}).post("/api/search", json=payload).status_code == 403
    pointer = db_session.get(AppSetting, ACTIVE_KEY)
    pointer.value_json = json.dumps({"package_id": None, "previous": package})
    db_session.commit()
    assert client.post("/api/search", json=payload).status_code == 409
    assert client.get("/api/radar/scanfactory/hosts").json()["items"] == ["192.0.2.15"]


def test_package_policy_uses_its_own_ad_file_even_with_same_snapshot_id(package, client_as, app_settings):
    account = user("slice-user", 1001)
    private_dir = app_settings.data_dir / "radar-diagnostics" / package
    for directory, title in ((app_settings.data_dir, "Stand policy"), (private_dir, "Package policy")):
        policy = gpo(title)
        export = mini_export([policy, account, {"dn": DN, "class": "domainDNS", "sid": DOMAIN_SID,
                                                "gpLink": f"[LDAP://{policy['dn']};0]"}])
        path = snapshot_path(directory, 1)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(gzip.compress(export.model_dump_json(by_alias=True, exclude_unset=True).encode()))
    client = client_as({"assets": "read", "ad": "read", "radar": "read"})
    request = {"kind": "user", "query": "slice-user", "entity_id": "user:1", "radar_package": package}
    def policies():
        result = client.post("/api/search", json=request)
        assert result.status_code == 200
        return next(s for s in result.json()["dossier"]["sections"] if s["id"] == "ad_policies")
    assert [row["title"] for row in policies()["items"]] == ["Package policy"]
    snapshot_path(private_dir, 1).rename(private_dir / "ad" / "archived.gz")
    missing = policies()
    assert missing["items"] == [] and "недоступна" in missing["note"]


def test_queue_and_due_schedule_resume_without_touching_package(package, db_session, monkeypatch):
    now = dt.datetime.now(dt.UTC)
    pointer = db_session.get(AppSetting, ACTIVE_KEY)
    pointer.value_json = json.dumps({"package_id": None, "previous": package})
    db_session.commit()
    queued = service.enqueue(db_session, [{"key": "radar/external_domains/0"}], actor="fixture")
    service.enqueue(db_session, [{"key": "platform/storage/0"}], actor="fixture")
    schedule = PlatformSchedule(module="radar", kind="nettrace_sync", target_id=0, interval_hours=12, next_run_at=now)
    db_session.add(schedule)
    pointer.value_json = json.dumps({"package_id": package, "previous": None})
    db_session.commit()
    starts = []
    monkeypatch.setattr(worker, "start_task", lambda db, task, actor, options: starts.append(task.key))
    assert tick(db_session, now) == []
    assert schedule.next_run_at == now and schedule.last_run_id is None
    worker.dispatch(db_session, now)
    assert starts == ["platform/storage/0"]
    assert service.steps(db_session, queued)[0].status == "queued"
    pointer.value_json = json.dumps({"package_id": None, "previous": package})
    db_session.commit()
    worker.dispatch(db_session, now)
    assert starts[-1] == "radar/external_domains/0"
    assert tick(db_session, now) == [schedule.last_run_id]


def test_live_connection_check_pins_generation_through_handler_commits(db_session):
    request = Request({"type": "http", "method": "POST", "path": "/api/radar/nettrace/test", "query_string": b""})
    dependency = radar_db(request, db_session)
    try:
        assert next(dependency) is db_session
        db_session.commit()
        with db_session.get_bind().engine.begin() as other:
            assert not other.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": worker.DISPATCH_LOCK})
    finally:
        dependency.close()
    with db_session.get_bind().engine.begin() as other:
        assert other.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": worker.DISPATCH_LOCK})
    db_session.add(AppSetting(key=ACTIVE_KEY, value_json=json.dumps({"package_id": "public", "previous": None})))
    db_session.commit()
    with pytest.raises(HTTPException) as exc:
        active_package(db_session)
    assert exc.value.status_code == 503


def test_eol_at_export_date_applies_to_publication_sort_filter_and_dossier(package, db_session, client_as):
    def seed(db):
        seen = dt.datetime(2000, 1, 1, tzinfo=dt.UTC)
        db.add_all([
            Asset(id=2, ip="10.0.0.8"),
            LifecycleSource(id="fixture", source_url="", checked_at=seen, last_success_at=seen),
        ])
        db.flush()
        db.add(LifecycleRelease(product="sample", cycle="1", source_id="fixture", last_seen_at=seen,
            source_url="", standard_until=dt.date(2001, 1, 1), state="supported", extension="none"))
        db.flush()
        db.add(LifecycleAlias(product="sample", key="1", cycle="1"))
        db.add_all(LifecycleIdentity(asset_id=asset_id, product="sample", key="1", version_reported=True) for asset_id in (1, 2))
        db.flush()

    seed(db_session)
    db_session.commit()
    with db_session.get_bind().engine.begin() as conn:
        conn.exec_driver_sql(f"SET LOCAL search_path TO stools_radar_{package}, pg_catalog")
        with Session(conn) as writer:
            seed(writer)
    client = client_as({"radar": "read", "assets": "read"})
    request = {"query": "edge", "kind": "host", "entity_id": "host:1"}
    assert client.post("/api/search", json=request).json()["dossier"]["entity"]["risk"]["level"] == "critical"
    assert client.post("/api/search", json={**request, "radar_package": package}).json()["dossier"]["entity"]["risk"] is None
    def sorted_hosts(db):
        ctes = host_ctes("SELECT '10.0.0.8'::text", True, critical=85, as_of=db.info.get("radar_as_of"))
        return db.execute(text("WITH " + ctes + "SELECT sort_risk FROM publication_hosts LIMIT 1")).scalar_one_or_none()
    assert lifecycle_detail(db_session, 1)["status"] == "eol"
    assert hosts_by_ip(db_session, {"10.0.0.8"}, True)["10.0.0.8"][0]["id"] == 2
    assert sorted_hosts(db_session) == 85
    with package_session(db_session, package) as reader:
        assert lifecycle_detail(reader, 1)["status"] == "supported"
        assert hosts_by_ip(reader, {"10.0.0.8"}, True) == {}
        assert sorted_hosts(reader) is None
