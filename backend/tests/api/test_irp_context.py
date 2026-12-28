"""Contract 1.3 through the real ASGI stack and isolated PostgreSQL."""
from collections import deque
from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text

from api.db.models import AuditEvent
from api.irp_config import SCOPES
from api.main import app
from api.modules.assets.models import Asset
from api.modules.ksc.models import KscServer, KscSnapshot
from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    NettraceEvaluation,
    NettraceSnapshot,
    PublicationAccess,
)
from api.modules.radar.nettrace_service import request_hash
from api.modules.siem.monitoring.models import SourceCount, SourceRun, SourceWindow
from api.routers import irp_context as ctx
from api.routers import irp_discovery, irp_network

BASE = "/api/integrations/irp/v1/"
AUTH = {"Authorization": "Bearer synthetic-context-test"}
PERIOD = {"source_ip": "192.0.2.1", "start": "2026-01-01T03:00:00+03:00", "end": "2026-01-01T01:00:00Z"}
FLOW = {"source_ip": "192.0.2.1", "target_ip": "198.51.100.10", "protocol": "tcp", "target_port": 443}
WHEN = datetime(2026, 1, 1, 1, 5, tzinfo=UTC)
START = int(datetime.fromisoformat(PERIOD["start"]).timestamp())


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", "synthetic-context-test")
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "siem_coverage,network_path,firewall_access")
    monkeypatch.setattr(ctx, "_recent", deque())


def read(client, method, data=None):
    response = client.post(BASE + method, json=data or {}, headers=AUTH)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["contract_version"] == "1.3"
    if data:
        assert body["query"] == data
        if body["status"] != "ok":
            assert set(body) == {"contract_version", "query", "status"}
        else:
            assert datetime.fromisoformat(body["as_of"]) == WHEN
            if method != "siem-coverage":
                assert set(body) == {"contract_version", "query", "status", "as_of", "decision"}
    return body


@pytest.mark.parametrize("method", ctx.METHODS)
def test_auth_before_json_no_cache_and_openapi(client, client_as, monkeypatch, method):
    url = BASE + method
    assert client_as("admin").post(url, content=b"{").status_code == 401
    assert client.post(url, content=b"{", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post(url, json={}, headers={**AUTH, "Origin": "https://other.invalid"}).status_code == 403
    bad = client.post(url, content=b"{", headers={**AUTH, "Content-Type": "application/json"})
    assert bad.status_code == 422 and bad.json() == {"detail": "invalid_request"}
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", "")
    refused = client.post(url, content=b"{", headers=AUTH)
    assert refused.status_code == 503 and refused.headers["cache-control"] == "no-store"
    operation = app.openapi()["paths"][url]["post"]
    assert {"HTTPBearer": []} in operation["security"]
    assert {"401", "403", "413", "422", "429", "503"} <= set(operation["responses"])


def test_separate_scopes_revoked_on_next_call(auth_client, db_session, monkeypatch):
    settings = "/api/settings/thewasp"
    admin = auth_client
    view = admin.get(settings).json()
    for scopes in (["exposure", "vm_findings"], ["network_path"], ["siem_coverage", "firewall_access"], []):
        changed = admin.put(settings, json={"revision": view["revision"], "scopes": scopes})
        assert changed.status_code == 200
        view = changed.json()
        caps = read(admin, "capabilities")["capabilities"]
        assert set(caps) == set(SCOPES)
        assert sorted(k for k in caps if caps[k] != "forbidden") == sorted(scopes)
        for method, scope in ctx.METHODS.items():
            if not scope:
                continue
            if scope in scopes:
                data = PERIOD if scope == "siem_coverage" else FLOW
                assert read(admin, method, data)["status"] == "not_configured"
            else:
                assert admin.post(BASE + method, content=b"{", headers=AUTH).status_code == 403
    monkeypatch.setattr(irp_discovery, "_state", lambda *_: pytest.fail("probed a forbidden source"))
    assert set(read(admin, "capabilities")["capabilities"].values()) == {"forbidden"}


def test_mixed_readiness_and_no_probes(client, db_session, monkeypatch):
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", ",".join(s for s in SCOPES if s != "vm_findings"))
    db_session.add_all([Asset(name="sample"), NettraceConfig(id=1, enabled=True)])
    db_session.commit()
    caps = read(client, "capabilities")["capabilities"]
    assert caps["network_path"] == caps["firewall_access"] == "unavailable"
    assert caps["assets"] == caps["owners"] == "ready"
    assert caps["software"] == caps["siem_coverage"] == "disabled"
    assert caps["vm_findings"] == "forbidden"
    assert "applications" not in caps


def test_read_only_probe_failure_does_not_hide_other_sources(client, db_session, monkeypatch):
    original = irp_discovery._state

    def probe(db, settings, scope):
        assert db.scalar(text("SHOW transaction_read_only")) == "on"
        if scope == "siem_coverage":
            raise ValueError("private-source-details")
        return original(db, settings, scope)

    monkeypatch.setattr(irp_discovery, "_state", probe)
    caps = read(client, "capabilities")["capabilities"]
    assert caps["siem_coverage"] == "unavailable" and caps["network_path"] == "disabled"


def test_discovery_software_and_rotated_token(auth_client, db_session, monkeypatch):
    admin = auth_client
    settings = "/api/settings/thewasp"
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "software,av")
    server = KscServer(name="synthetic")
    db_session.add(server)
    db_session.flush()
    snap = KscSnapshot(server_id=server.id, source="file", hosts=1, catalog_inventory_count=0, collected_at=WHEN)
    db_session.add(snap)
    db_session.commit()
    caps = read(admin, "capabilities")["capabilities"]
    assert caps["software"] == "unavailable" and caps["av"] == "ready"
    snap.hosts = 0
    snap.analyzer_version = "complete"
    db_session.commit()
    assert read(admin, "capabilities")["capabilities"]["software"] == "ready"
    view = admin.get(settings).json()
    updated = admin.put(settings, json={"revision": view["revision"], "scopes": [], "token": "synthetic-rotated-token"})
    assert updated.status_code == 200
    for path in ctx.PATHS:
        assert admin.post(path, headers=AUTH, content=b"{").status_code == 401


def test_audit_rate_limit_and_size(client, db_session, monkeypatch):
    monkeypatch.setattr(ctx, "RATE", 3)
    url = BASE + "network-path"
    oversized = client.post(url, content=b" " * 2_000_001, headers=AUTH)
    assert oversized.status_code == 413 and oversized.headers["cache-control"] == "no-store"
    assert not ctx._recent
    chunks = iter((b" " * 1_000_000, b" " * 1_000_001))
    assert client.post(url, content=chunks, headers=AUTH).status_code == 413
    # A streamed request reaches the authenticated budget before the size is known.
    assert len(ctx._recent) == 1
    bad = client.post(url + "?private=hidden", json={**FLOW, "private": "hidden"}, headers=AUTH)
    assert bad.status_code == 422 and "hidden" not in bad.text
    read(client, "network-path", FLOW)
    refused = client.post(url, json=FLOW, headers=AUTH)
    assert refused.status_code == 429 and 0 < int(refused.headers["retry-after"]) <= 60
    assert refused.headers["cache-control"] == "no-store"
    rows = db_session.scalars(select(AuditEvent).where(AuditEvent.path == url).order_by(AuditEvent.id).limit(10)).all()
    assert [row.status for row in rows] == [413, 413, 422, 200, 429]
    assert [row.login for row in rows] == ["—", "TheWASP", "TheWASP", "TheWASP", "TheWASP"]
    for row in rows:
        assert row.ip is None
        assert row.summary.split(" elapsed_ms=")[0] in ("result=refused", "result=not_configured")
        assert row.summary.split(" elapsed_ms=")[1].isdigit()


def test_strict_inputs(client):
    for update in ({"source_ip": "fe80::1%1"}, {"source_ip": "192.0.2.999"}, {"start": "2026-01-01"},
                   {"start": "2026-01-01T00:00:00"}, {"start": PERIOD["end"]}, {"end": "2026-01-08T00:00:01Z"},
                   {"end": "2026-02-31T12:00:00Z"}, {"start": 10}):
        assert client.post(BASE + "siem-coverage", json={**PERIOD, **update}, headers=AUTH).status_code == 422
    for update in ({"target_ip": "bad"}, {"target_port": True}, {"target_port": "443"}, {"target_port": 0},
                   {"target_port": 65536}, {"protocol": "icmp"}, {"target_port": 80.5}):
        assert client.post(BASE + "firewall-access", json={**FLOW, **update}, headers=AUTH).status_code == 422
    assert client.post(BASE + "capabilities", json=FLOW, headers=AUTH).status_code == 422
    read(client, "network-path", {**FLOW, "target_ip": "2001:DB8::0001", "protocol": "udp", "target_port": 65535})
    read(client, "siem-coverage", {**PERIOD, "end": "2026-01-08T00:00:00.000Z"})


def report(db, windows=(), **kwargs):
    asset = Asset(name="source")
    db.add(asset)
    db.flush()
    card = {"id": asset.id, "ip": PERIOD["source_ip"], "seen_at": WHEN.isoformat()}
    data = {"kind": "sources", "status": "done", "demo": False, "scope": "test", "config": {"all_sources": False},
                "start": START, "end": START + 3600, "step": 900, "targets": [card], "scope_filter": "test",
                "version": 1, "note": "", "finished_at": WHEN}
    run = SourceRun(**{**data, **kwargs})
    db.add(run)
    db.flush()
    db.add_all(SourceWindow(run_id=run.id, ts=START + i * run.step, events=100) for i in windows)
    db.commit()
    return run


def count(db, run, n, offset=0, **kwargs):
    ts = START + offset * run.step
    fields = {"run_id": run.id, "ts": ts, "count": n, "kind": "source", "source_key": "source", "device_key": "device",
                  "product_key": "product", "asset_id": run.targets[0]["id"] if run.targets else None, "match": "ip",
                  "host": "", "ip": PERIOD["source_ip"], "uuid": "", "vendor": "", "product": "", "subsystem": "", "generator": "",
                  "first_ms": ts * 1000, "last_ms": ts * 1000}
    db.add(SourceCount(**{**fields, **kwargs}))
    db.commit()


@pytest.mark.parametrize("number,decision,events", [(4, "complete", 0), (3, "partial", 0), (0, "none", None)])
def test_verified_windows_only(client, db_session, number, decision, events):
    report(db_session, range(number))
    assert read(client, "capabilities")["capabilities"]["siem_coverage"] == "ready"
    result = read(client, "siem-coverage", PERIOD)
    assert (result["decision"], result["checked_windows"], result["expected_windows"], result["events"]) == (
        decision, number, 4, events)


def test_single_run_duplicates_unverified_and_interval_edges(client, db_session):
    db = db_session
    report(db, range(4), demo=True)
    report(db, range(4), status="running", finished_at=None)
    assert read(client, "siem-coverage", PERIOD)["status"] == "not_configured"
    report(db, [1, 3])
    run = report(db, [0, 2])
    count(db, run, 5)
    count(db, run, 5)
    count(db, run, 1, offset=2)
    count(db, run, 10, offset=1)
    count(db, run, 20, ip="192.0.2.3", asset_id=None)
    count(db, run, 40, kind="internal")
    result = read(client, "siem-coverage", PERIOD)
    assert result["decision"] == "partial" and result["checked_windows"] == 2 and result["events"] == 6
    half = read(client, "siem-coverage", {**PERIOD, "end": "2026-01-01T00:30:00Z"})
    assert half["events"] == 5 and half["expected_windows"] == 2
    for end in ("2026-01-01T00:31:00Z", "2026-01-01T00:30:00.001Z"):
        assert read(client, "siem-coverage", {**PERIOD, "end": end})["status"] == "not_configured"
    count(db, run, 7)
    assert read(client, "siem-coverage", PERIOD)["status"] == "error"


def test_partial_overlap_unknown_and_shared_address(client, db_session):
    run = report(db_session, [1, 2], start=START + 900, end=START + 2700)
    result = read(client, "siem-coverage", PERIOD)
    assert result["checked_windows"] == 2 and result["expected_windows"] == 4 and result["decision"] == "partial"
    assert read(client, "siem-coverage", {**PERIOD, "source_ip": "192.0.2.33"})["status"] == "not_found"
    run.targets = [{**run.targets[0], "seen_at": "2020-01-01T00:00:00Z"}]
    db_session.commit()
    assert read(client, "siem-coverage", PERIOD)["status"] == "not_configured"
    run.targets = [*run.targets, {**run.targets[0], "id": run.targets[0]["id"] + 1}]
    db_session.commit()
    assert read(client, "siem-coverage", PERIOD)["status"] == "ambiguous"


def test_global_runs_ipv6_precision_and_ambiguity(client, db_session):
    run = report(db_session, [0], targets=[], config={"all_sources": True})
    query = {**PERIOD, "source_ip": "2001:DB8::0001"}
    assert read(client, "siem-coverage", query)["status"] == "not_found"
    count(db_session, run, ctx.MAX_EVENTS, ip="2001:db8::1", match="unmatched")
    assert read(client, "siem-coverage", query)["events"] == ctx.MAX_EVENTS
    count(db_session, run, 1, ip="2001:db8::1", match="unmatched", source_key="second")
    assert read(client, "siem-coverage", query)["status"] == "error"
    count(db_session, run, 2, ip="2001:db8::1", device_key="second")
    assert read(client, "siem-coverage", query)["status"] == "ambiguous"


def topology(db):
    meta = {"id": "set-0123456789abcdef", "oldest_collected_at": WHEN.isoformat(), "devices": [
        {"device": {"id": "edge"}, "topology_snapshot": {"id": "t1"}, "policy_snapshot": {"id": "p1"}}]}
    snap = NettraceSnapshot(generation=1, snapshot_set_id=meta["id"], snapshot_set=meta, device_count=1)
    db.add(snap)
    db.flush()
    db.add(NettraceConfig(id=1, latest_snapshot_id=snap.id, enabled=True))
    db.commit()
    return snap


def publication(db, snap, status="subset"):
    pub = {"external": FLOW["target_ip"], "protocol": "tcp", "ports": "443",
           "internal": "10.0.0.1", "translated_ports": "8443"}
    device = NettraceDevice(snapshot_id=snap.id, name="private", device_id="edge",
                            document={"publications": [pub], "firewall": {"status": "ok"}})
    db.add(device)
    db.flush()
    data = {"collected_at": WHEN.isoformat(), "segments": [
        {"protocol": "tcp", "ports": "443", "status": status, "sources": ["192.0.2.0/24"],
         "exclusions": ["192.0.2.2/32"], "rules": ["private"]}]}
    row = PublicationAccess(device_row_id=device.id, publication_index=0, status=status, data=data)
    db.add(row)
    db.commit()
    return row


def test_independent_policy_external_port_and_path(client, db_session, monkeypatch):
    db = db_session
    snap = topology(db)
    caps = read(client, "capabilities")["capabilities"]
    assert caps["network_path"] == "ready" and caps["firewall_access"] == "unavailable"
    assert read(client, "firewall-access", FLOW)["status"] == "not_configured"
    publication(db, snap)
    assert read(client, "capabilities")["capabilities"]["firewall_access"] == "ready"
    assert read(client, "network-path", FLOW)["decision"] == "unknown"
    for src in ("10.0.0.1", "2001:DB8::0001"):
        assert read(client, "firewall-access", {**FLOW, "source_ip": src})["decision"] == "unknown"
    # Treat a TEST-NET source as public only inside this fixture.
    monkeypatch.setattr(irp_network, "public_source", lambda _: True)
    assert read(client, "firewall-access", FLOW)["decision"] == "allow"
    assert read(client, "firewall-access", {**FLOW, "source_ip": "192.0.2.2"})["decision"] == "deny"
    for update in ({"target_port": 8443}, {"protocol": "udp"},
                   {"source_ip": FLOW["target_ip"], "target_ip": FLOW["source_ip"]}):
        assert read(client, "firewall-access", {**FLOW, **update})["status"] == "not_found"
    publication(db, snap, "blocked")
    assert read(client, "firewall-access", FLOW)["status"] == "ambiguous"
    db.get(NettraceConfig, 1).generation += 1
    db.commit()
    assert read(client, "network-path", FLOW)["status"] == "not_configured"
    assert read(client, "firewall-access", FLOW)["status"] == "not_configured"


def test_explicit_block_and_incomplete_policy(client, db_session, monkeypatch):
    monkeypatch.setattr(irp_network, "public_source", lambda _: True)
    row = publication(db_session, topology(db_session), "blocked")
    assert read(client, "firewall-access", FLOW)["decision"] == "deny"
    row.data = {"segments": []}
    row.status = "unknown"
    db_session.commit()
    assert read(client, "firewall-access", FLOW)["decision"] == "unknown"
    device = db_session.get(NettraceDevice, row.device_row_id)
    device.document = {**device.document, "firewall": {"status": "no_scope"}}
    db_session.commit()
    assert read(client, "capabilities")["capabilities"]["firewall_access"] == "unavailable"
    assert read(client, "firewall-access", FLOW)["status"] == "not_configured"


def test_only_verified_matching_evaluation(client, db_session, monkeypatch):
    db = db_session
    snap = topology(db)
    request = {"source": {"address": FLOW["source_ip"]}, "destination": {"address": FLOW["target_ip"], "port": 443},
               "protocol": "tcp"}
    hop = {"device": {"id": "edge"}, "packet_after": {"destination_port": 8443},
           "snapshots": {"topology": {"id": "t1"}, "policy": {"id": "p1"}}}
    result = {"request": request, "snapshot_set_id": snap.snapshot_set_id, "complete": True, "truncated": False,
              "verdict": "allowed", "snapshots": snap.snapshot_set["devices"],
              "paths": [{"verdict": "allowed", "hops": [hop]}]}
    row = NettraceEvaluation(request=request, request_hash=request_hash(request), generation=1, response=result,
                             snapshot_set_id=snap.snapshot_set_id, snapshot_set=snap.snapshot_set, finished_at=WHEN,
                             verdict="allowed", consistent=True)
    db.add(row)
    db.commit()
    monkeypatch.setattr("api.modules.radar.nettrace_service.evaluate", lambda *_: pytest.fail("live evaluation"))
    assert read(client, "network-path", FLOW)["decision"] == "reachable"
    for update in ({"target_port": 8443}, {"protocol": "udp"}, {"target_ip": "2001:DB8::0001"},
                   {"target_ip": FLOW["source_ip"], "source_ip": FLOW["target_ip"]}):
        assert read(client, "network-path", {**FLOW, **update})["decision"] == "unknown"
    for update in ({"complete": False}, {"truncated": True}, {"snapshot_set_id": "other"},
                   {"request": {}}, {"paths": []}, {"missing_data": ["private"]}, {"verdict": "conditional"}):
        row.response = {**result, **update}
        db.commit()
        assert read(client, "network-path", FLOW)["decision"] == "unknown"
    row.verdict = "blocked"
    row.response = {**result, "verdict": "blocked", "paths": []}
    db.commit()
    assert read(client, "network-path", FLOW)["decision"] == "blocked"
    row.consistent = False
    db.commit()
    assert read(client, "network-path", FLOW)["decision"] == "unknown"
