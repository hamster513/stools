"""IRP uses the same confirmed host findings and identity as Assets."""
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, event, text
from sqlalchemy.orm import Session

from api.db.models import AppSetting
from api.main import app
from api.modules.assets.models import Asset, AssetObservation, AssetZone, Network
from api.modules.vm.models import VmCve, VmHost, VmHostCve
from api.modules.vm.sbom_models import HostSbomScan, VmHostCoverage, VmSbomConfirmedCve
from api.routers import irp_enrichment
from api.timeutil import utcnow


@pytest.fixture
def lookup(app_settings, monkeypatch):
    client = TestClient(app)
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", "summary-test-token")
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "assets,vm")

    def call(kind, value, source="vm", *, aliases=()):
        sources = [source] if isinstance(source, str) else source
        entities = [{"kind": k, "value": v} for k, v in [(kind, value), *aliases]]
        response = client.post("/api/integrations/irp/v1/enrichment",
                               json={"entities": entities, "sources": sources},
                               headers={"Authorization": "Bearer summary-test-token"})
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        results = response.json()["results"]
        return results[0] if isinstance(source, str) else results

    return call


def test_location_uses_assigned_network_even_for_secondary_address(db_session, lookup):
    db = db_session
    db.add(AssetZone(name="test-zone"))
    db.flush()
    assigned = Network(cidr="192.0.2.0/24", zone="test-zone", site="  DC-1  ")
    secondary = Network(cidr="198.51.100.0/24", site="  ")
    db.add_all([assigned, secondary])
    db.flush()
    db.add_all([Asset(name="gateway", network_id=assigned.id, ip="192.0.2.10", preserved_ips=["198.51.100.10"]),
                Asset(name="blank", network_id=secondary.id), Asset(name="none")])
    db.commit()

    match, = lookup("ip", "198.51.100.10", "assets")["data"]["matches"]
    assert (match["zone"], match["site"]) == ("test-zone", "DC-1")
    for name in ("blank", "none"):
        match, = lookup("host", name, "assets")["data"]["matches"]
        assert (match["zone"], match["site"]) == (None, None)


def test_confirmed_summary_precedes_limit_and_uses_merged_asset_identity(db_session, lookup):
    db = db_session
    asset = Asset(name="merged-target")
    host = VmHost(hostname="scanner-name", ip="192.0.2.5")
    cves = [f"CVE-2026-{1100 + i}" for i in range(24)]
    db.add_all([asset, host, *(VmCve(cve_id=cve) for cve in cves)])
    db.flush()
    old = Asset(name="old-name", merged_into=asset.id)
    db.add(old)
    db.flush()
    scanner_link = AssetObservation(asset_id=old.id, source="vm", source_key="scanner-name|192.0.2.5",
                                    ips=["198.51.100.5"], seen_at=utcnow())
    db.add(scanner_link)
    # Confirmed SBOM belongs to the canonical asset, whose risk host is independent of the legacy alias.
    db.add_all([VmHostCve(host_id=host.id, cve_id=cve, risk=80) for cve in cves[:22]])
    db.add_all([VmSbomConfirmedCve(asset_id=asset.id, cve_id=cves[0], risk=85),
                VmSbomConfirmedCve(asset_id=asset.id, cve_id=cves[22], risk=10)])
    db.add(HostSbomScan(asset_id=asset.id, status="ready", target="abc", requested_at=utcnow(), scan_at=utcnow(),
                        checked=2, scanned_components=2, findings=[{"vuln_id": cves[23], "assessment": "candidate"}]))
    db.commit()

    for kind, value in (("host", "old-name"), ("ip", "198.51.100.5"), ("host", "scanner-name")):
        result = lookup(kind, value)
        assert result["status"] == "ok"
        data = result["data"]
        assert data["matches"] == [{"id": str(host.id), "hostname": host.hostname, "ip": host.ip}]
        assert data["summary"] == {"risk": 85, "risk_level": "critical", "total": 23, "critical": 1,
                                   "high": 21, "scanned_at": None}
        assert data["truncated"] and len(data["vulnerabilities"]) == 20
        assert data["vulnerabilities"][0] == {"cve_id": cves[0], "risk": 85}

    scanner_link.gone_at = utcnow()
    db.commit()
    legacy = lookup("host", "scanner-name")["data"]["summary"]
    assert (legacy["total"], legacy["risk"]) == (22, 80)


def test_sbom_only_has_risk_host_id_and_actual_scan_time(db_session, lookup):
    db = db_session
    asset = Asset(name="sbom-only", ip="192.0.2.8")
    cve = VmCve(cve_id="CVE-2026-1200")
    scanned = datetime(2026, 1, 2, tzinfo=UTC)
    db.add_all([asset, cve])
    db.flush()
    db.add_all([VmSbomConfirmedCve(asset_id=asset.id, cve_id=cve.cve_id, risk=42),
                HostSbomScan(asset_id=asset.id, status="ready", target="abc", requested_at=scanned, scan_at=scanned,
                             checked=2, scanned_components=2)])
    db.commit()
    result = lookup("host", "sbom-only")
    assert result["status"] == "ok"
    assert result["data"]["matches"] == [{"id": str(-asset.id), "hostname": "sbom-only", "ip": asset.ip}]
    summary = result["data"]["summary"]
    assert summary == {"risk": 42, "risk_level": "medium", "total": 1, "critical": 0, "high": 0,
                       "scanned_at": "2026-01-02T00:00:00Z"}


def test_legacy_hosts_distinguish_covered_empty_from_unknown(db_session, lookup):
    db = db_session
    observed = datetime(2026, 4, 2, tzinfo=UTC)
    covered = VmHost(hostname="covered", ip="192.0.2.10")
    unknown = VmHost(hostname="unknown", ip="192.0.2.11")
    db.add_all([covered, unknown, VmHostCoverage(source_key="covered|192.0.2.10", observed_at=observed)])
    db.commit()
    for name, count, timestamp in (("covered", 0, "2026-04-02T00:00:00Z"), ("unknown", None, None)):
        result = lookup("host", name)
        assert result["status"] == "ok"
        assert result["observed_at"] == timestamp
        assert result["data"]["summary"] == {"risk": None, "risk_level": None, "total": count,
                                             "critical": count, "high": count, "scanned_at": None}

def test_multiple_exact_vm_links_and_unrelated_direct_collision(db_session, lookup):
    db = db_session
    asset = Asset(name="canonical")
    a = VmHost(hostname="a", ip="192.0.2.1")
    b = VmHost(hostname="b", ip="192.0.2.2")
    cve = VmCve(cve_id="CVE-2026-1201")
    db.add_all([asset, a, b, cve])
    db.flush()
    for host, score in ((a, 82), (b, 87)):
        db.add_all([AssetObservation(asset_id=asset.id, source="vm", source_key=f"{host.hostname}|{host.ip}",
                                     seen_at=utcnow()), VmHostCve(host_id=host.id, cve_id=cve.cve_id, risk=score)])
    # The shared risk view prefers MaxPatrol on this exact asset/CVE overlap.
    db.add(VmSbomConfirmedCve(asset_id=asset.id, cve_id=cve.cve_id, risk=99))
    db.commit()

    result = lookup("host", "canonical")
    assert result["status"] == "ok"
    assert [row["id"] for row in result["data"]["matches"]] == [str(a.id), str(b.id)]
    assert result["data"]["summary"] == {"risk": 87, "risk_level": "critical", "total": 1, "critical": 1,
                                         "high": 0, "scanned_at": None}
    assert result["data"]["vulnerabilities"] == [{"cve_id": cve.cve_id, "risk": 87}]
    # The scanner's own name also resolves the canonical summary, preserving its single legacy match.
    direct = lookup("host", "a")
    assert direct["data"]["matches"] == [{"id": str(a.id), "hostname": "a", "ip": a.ip}]
    assert direct["data"]["summary"] == result["data"]["summary"]
    # The same scanner name can belong to a second, independently linked asset.
    other = Asset(name="independent")
    duplicate = VmHost(hostname="a", ip="192.0.2.8")
    db.add_all([other, duplicate])
    db.flush()
    db.add(AssetObservation(asset_id=other.id, source="vm", source_key="a|192.0.2.8", seen_at=utcnow()))
    db.commit()
    assert lookup("host", "a")["status"] == "ambiguous"
    db.add(VmHost(hostname="canonical", ip="192.0.2.99"))
    db.commit()
    collision = lookup("host", "canonical")
    assert collision["status"] == "ambiguous"
    assert "summary" not in collision["data"]


def test_explicit_empty_export_without_legacy_id(db_session, lookup):
    db = db_session
    asset = Asset(name="explicitly-covered")
    observed = datetime(2026, 3, 10, tzinfo=UTC)
    db.add(asset)
    db.flush()
    db.add_all([AssetObservation(asset_id=asset.id, source="vm", source_key="source-host|192.0.2.8",
                                 ips=["198.51.100.8"], seen_at=utcnow()),
                VmHostCoverage(source_key="source-host|192.0.2.8", observed_at=observed)])
    db.commit()
    result = lookup("ip", "198.51.100.8")
    assert result["status"] == "ok"
    assert result["observed_at"] == "2026-03-10T00:00:00Z"
    assert result["data"] == {"matches": [], "truncated": False, "vulnerabilities": [],
                              "summary": {"risk": None, "risk_level": None, "total": 0, "critical": 0, "high": 0,
                                          "scanned_at": None}}

def test_linked_hosts_beyond_match_limit_contribute_and_cannot_hide_collision(db_session, lookup):
    db = db_session
    asset = Asset(name="many-links")
    cve = VmCve(cve_id="CVE-2026-1202")
    hosts = [VmHost(hostname=f"scan-{i}", ip=f"192.0.2.{i}") for i in range(1, 23)]
    db.add_all([asset, cve, *hosts])
    db.flush()
    db.add_all([AssetObservation(asset_id=asset.id, source="vm", source_key=f"{host.hostname}|{host.ip}",
                                 seen_at=utcnow()) for host in hosts])
    db.add(VmHostCve(host_id=hosts[-1].id, cve_id=cve.cve_id, risk=0))
    db.commit()

    result = lookup("host", asset.name)
    assert result["status"] == "ok" and result["data"]["truncated"]
    assert len(result["data"]["matches"]) == 20
    assert result["data"]["summary"] == {"risk": 0, "risk_level": "low", "total": 1, "critical": 0,
                                         "high": 0, "scanned_at": None}
    db.add(VmHost(hostname=asset.name, ip="198.51.100.40"))
    db.commit()
    collision = lookup("host", asset.name)
    assert collision["status"] == "ambiguous" and collision["data"]["truncated"]
    assert "summary" not in collision["data"]

def test_invalid_stored_vm_settings_produce_safe_source_error(db_session, lookup):
    db_session.add_all([Asset(name="settings-test"), VmHost(hostname="settings-test", ip="192.0.2.17"),
                        AppSetting(key="vm", value_json='["invalid-private-value"]')])
    db_session.commit()
    result, asset = lookup("host", "settings-test", ["vm", "assets"])
    assert asset["status"] == "ok" and asset["data"]["matches"][0]["name"] == "settings-test"
    assert result["status"] == "error" and result["data"] == {}
    assert result["error"] == "source query failed"

def test_clean_requires_coverage_for_every_live_vm_observation(db_session, lookup):
    db = db_session
    asset = Asset(name="two-feeds")
    db.add(asset)
    db.flush()
    keys = ["scan|192.0.2.1", "packages|192.0.2.2"]
    db.add_all([AssetObservation(asset_id=asset.id, source="vm", source_key=key,
                                 seen_at=utcnow()) for key in keys])
    db.add(VmHostCoverage(source_key=keys[0], observed_at=utcnow()))
    db.commit()

    for expected in (None, 0):
        result = lookup("host", asset.name)
        assert result["status"] == "ok" and result["data"]["matches"] == []
        assert result["data"]["summary"] == {"risk": None, "risk_level": None, "total": expected,
                                             "critical": expected, "high": expected, "scanned_at": None}
        if expected is None:
            db.add(VmHostCoverage(source_key=keys[1], observed_at=utcnow()))
            db.commit()


@pytest.mark.parametrize("kind", ["host", "domain"])
def test_scanner_name_includes_covered_hosts_without_a_vm_id(db_session, lookup, kind):
    db = db_session
    clean = Asset(name="pinned-clean")
    clean_key = "ScAnNeR.Example|192.0.2.1"
    db.add(clean)
    db.flush()
    db.add_all([AssetObservation(asset_id=clean.id, source="vm", source_key=clean_key, seen_at=utcnow()),
                VmHostCoverage(source_key=clean_key, observed_at=utcnow())])
    db.commit()

    result = lookup(kind, "scanner.example")
    assert result["status"] == "ok" and result["data"]["matches"] == []
    assert result["data"]["summary"]["total"] == 0
    assert lookup(kind, "scanner.exam")["status"] == "not_found"

    other = Asset(name="pinned-vulnerable")
    scan = VmHost(hostname="scanner.example", ip="192.0.2.2")
    cve = VmCve(cve_id="CVE-2026-1203")
    db.add_all([other, scan, cve])
    db.flush()
    db.add_all([AssetObservation(asset_id=other.id, source="vm", source_key=f"{scan.hostname}|{scan.ip}",
                                 seen_at=utcnow()), VmHostCve(host_id=scan.id, cve_id=cve.cve_id, risk=60)])
    db.commit()
    collision = lookup(kind, "scanner.example")
    assert collision["status"] == "ambiguous" and "summary" not in collision["data"]


@pytest.mark.parametrize("failing_sibling", [None, "invalid asset", "sql"])
def test_import_replacement_cannot_mix_host_id_coverage_and_risk(db_session, lookup, monkeypatch, failing_sibling):
    db = db_session
    engine = db.get_bind()
    asset = Asset(name="stable-snapshot", fqdn="stable.corp.test", preserved_ips={} if failing_sibling == "invalid asset" else [])
    if failing_sibling == "sql":
        exists, _ = irp_enrichment.ADAPTERS["assets"]

        def invalid_query(session, entity):
            session.execute(text("select 1/0"))
            pytest.fail("the SQL error did not occur")

        monkeypatch.setitem(irp_enrichment.ADAPTERS, "assets", (exists, invalid_query))
    scanner_name, ip = "source-scan", "192.0.2.8"
    source_key = f"{scanner_name}|{ip}"
    first, second = "CVE-2026-1204", "CVE-2026-1205"
    old = VmHost(hostname=scanner_name, ip=ip)
    before, after = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 2, 1, tzinfo=UTC)
    db.add_all([asset, old, VmCve(cve_id=first), VmCve(cve_id=second)])
    db.flush()
    old_id = old.id
    db.add_all([AssetObservation(asset_id=asset.id, source="vm", source_key=source_key, seen_at=before),
                VmHostCoverage(source_key=source_key, observed_at=before),
                VmHostCve(host_id=old_id, cve_id=first, risk=80)])
    db.commit()
    replacements = []

    def replace_after_coverage(connection, cursor, statement, params, context, many):
        if replacements or "max(vm_host_cve_coverage.observed_at)" not in statement:
            return
        with Session(engine) as writer:
            writer.execute(delete(VmHost).where(VmHost.id == old_id))
            writer.execute(delete(VmHostCoverage).where(VmHostCoverage.source_key == source_key))
            new = VmHost(hostname=scanner_name, ip=ip)
            writer.add(new)
            writer.flush()
            replacements.append(new.id)
            writer.add_all([VmHostCoverage(source_key=source_key, observed_at=after),
                            VmHostCve(host_id=new.id, cve_id=second, risk=95)])
            writer.commit()

    event.listen(engine, "after_cursor_execute", replace_after_coverage)
    try:
        if failing_sibling:
            prior, error, alias, alias_error = lookup("host", asset.name, ["vm", "assets"],
                                                      aliases=[("domain", asset.fqdn)])
            assert error["status"] == alias_error["status"] == "error"
            assert alias["status"] == "ok" and alias["data"] == prior["data"]
            assert alias["observed_at"] == prior["observed_at"]
        else:
            preceding, prior = lookup("host", asset.name, ["assets", "vm"])
            assert preceding["status"] == "ok"
    finally:
        event.remove(engine, "after_cursor_execute", replace_after_coverage)
    new_id, = replacements
    assert new_id != old_id
    current = lookup("host", asset.name)
    for result, host_id, cve, risk, timestamp in (
        (prior, old_id, first, 80, "2026-01-01T00:00:00Z"),
        (current, new_id, second, 95, "2026-02-01T00:00:00Z"),
    ):
        assert result["status"] == "ok" and result["observed_at"] == timestamp
        assert result["data"]["matches"][0]["id"] == str(host_id)
        assert result["data"]["vulnerabilities"] == [{"cve_id": cve, "risk": risk}]
        assert result["data"]["summary"]["risk"] == risk

def test_repeatable_read_is_limited_to_authorized_vm_batches(db_session, lookup, monkeypatch):
    db_session.add(Asset(name="isolation-probe"))
    db_session.commit()
    observed = []
    check = text("SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only')")
    ordinary = db_session.execute(check).one()
    exists, adapter = irp_enrichment.ADAPTERS["assets"]

    def inspect(session, entity):
        observed.append(session.execute(check).one())
        return adapter(session, entity)

    monkeypatch.setitem(irp_enrichment.ADAPTERS, "assets", (exists, inspect))
    assert lookup("host", "isolation-probe", "assets")["status"] == "ok"
    assert lookup("host", "isolation-probe", ["assets", "vm"])[0]["status"] == "ok"
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "assets")
    asset, vm = lookup("host", "isolation-probe", ["assets", "vm"])
    assert asset["status"] == "ok" and vm["status"] == "not_configured"
    assert observed == [ordinary, ("repeatable read", "on"), ordinary]

def test_lost_batch_connection_does_not_resume_with_a_new_snapshot(db_session, lookup, monkeypatch):
    db_session.add_all([Asset(name="lost", fqdn="lost.example"), VmHost(hostname="lost", ip="192.0.2.2")])
    db_session.commit()
    calls = []
    exists, _ = irp_enrichment.ADAPTERS["assets"]

    def disconnect(session, entity):
        calls.append(entity.value)
        pid = session.scalar(text("select pg_backend_pid()"))
        with Session(db_session.get_bind()) as writer:
            assert writer.scalar(text("select pg_terminate_backend(:pid)"), {"pid": pid})
        session.execute(text("select 1"))
        pytest.fail("the terminated connection remained available")

    monkeypatch.setitem(irp_enrichment.ADAPTERS, "assets", (exists, disconnect))
    vm, failed, later_vm, later_asset = lookup("host", "lost", ["vm", "assets"], aliases=[("domain", "lost.example")])
    assert vm["status"] == "ok"
    for row in (failed, later_vm, later_asset):
        assert row["status"] == "error" and row["error"] == "source query failed" and row["data"] == {}
    assert calls == ["lost"]
