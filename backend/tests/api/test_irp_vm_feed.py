"""TheWASP feed uses real PostgreSQL views and an isolated, disposable snapshot directory."""

from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.modules.assets.models import Asset, AssetObservation
from api.modules.vm.models import VmCve, VmFindingStateRef, VmHost, VmHostCve, VmImport, VmJob
from api.modules.vm.sbom_models import HostSbomScan, VmHostCoverage, VmSbomConfirmedCve
from api.modules.vm.services import irp_feed_store as store
from api.platform.findings.models import FindingState
from api.settings import get_settings
from api.timeutil import utcnow

PREFIX = "/api/integrations/irp/v1/"
PAGE = PREFIX + "vm-findings"
DETAILS = PREFIX + "vm-finding-details"
AUTH = {"Authorization": "Bearer synthetic-feed"}
CVE = "CVE-2026-1000"


@pytest.fixture
def client(app_settings):
    # Drive the producer explicitly. Do not start unrelated background jobs while seeding VM tables.
    test_client = TestClient(app)
    yield test_client
    test_client.close()


@pytest.fixture
def feed(monkeypatch, app_settings, tmp_path):
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", "synthetic-feed")
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "vm_findings")
    monkeypatch.setenv("STOOLS_DATA_DIR", str(tmp_path))
    return get_settings()


@pytest.mark.parametrize("path", [PAGE, DETAILS])
def test_access_before_validation_and_openapi(client, client_as, feed, monkeypatch, path):
    def check(code, headers, caller=client):
        r = caller.post(path, headers={**headers, "Content-Type": "application/json"}, content=b"{")
        assert r.status_code == code and r.headers["cache-control"] == "no-store"
        assert "synthetic-feed" not in r.text

    check(401, {}, client_as("admin"))
    check(401, {"Authorization": "Bearer wrong"})
    check(422, AUTH)
    check(403, {**AUTH, "Origin": "https://other.example.org"})
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "vm,assets,exposure")
    check(403, AUTH)
    monkeypatch.setenv("STOOLS_IRP_SERVICE_TOKEN", "")
    check(503, AUTH)
    operation = app.openapi()["paths"][path]["post"]
    assert {"HTTPBearer": []} in operation["security"]
    assert {"200", "401", "403", "409", "422", "503"} <= operation["responses"].keys()


def test_no_snapshot_and_strict_input(client, feed):
    for payload in (
        {},
        {"limit": 0},
        {"limit": True},
        {"limit": 1001},
        {"cursor": "bad"},
        {"limit": 1, "cursor": None},
        {"limit": 10, "filter": "x"},
    ):
        assert client.post(PAGE, json=payload, headers=AUTH).status_code == 422
    for keys in ([], ["x"] * 21, [None]):
        assert client.post(DETAILS, json={"snapshot_id": "s1", "keys": keys}, headers=AUTH).status_code == 422
    assert client.post(PAGE, json={"limit": 100}, headers=AUTH).status_code == 503
    assert client.post(DETAILS, json={"snapshot_id": "missing", "keys": ["x"]}, headers=AUTH).status_code == 409


def publish(db, settings):
    from api.modules.vm.services.irp_feed_store import rebuild

    db.commit()
    with db.__class__(db.get_bind()) as reader:
        return rebuild(reader, settings, force=True)


def post(client, payload, path=PAGE):
    result = client.post(path, headers=AUTH, json=payload)
    assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
    assert len(result.content) < 2_000_000
    return result.json()


def sample(db, size=25):
    host = VmHost(hostname="Host1", ip="192.0.2.1", zone="unmarked")
    asset = Asset(name="host1", ip=host.ip, fqdn="host1.example.org")
    cves = [VmCve(cve_id=f"CVE-2026-{1000 + i}", description="Advisory", epss=0.1) for i in range(size)]
    db.add_all([host, asset, *cves, VmImport(source="file", hosts=1, pairs=size, cves=size)])
    db.flush()
    seen = utcnow() - timedelta(hours=1)
    link = AssetObservation(asset_id=asset.id, source="vm", source_key="Host1|192.0.2.1", seen_at=seen)
    db.add_all([link, VmHostCoverage(source_key=link.source_key, observed_at=seen)])
    db.add_all(VmHostCve(host_id=host.id, cve_id=c.cve_id, risk=80) for c in cves)
    return host, asset, link


def test_stable_pages_across_refresh_and_details(feed, db_session, client):
    db = db_session
    _, asset, _ = sample(db)
    sid = publish(db, feed)
    assert sid
    first = post(client, {"limit": 10})
    assert first["complete"] is True and first["contract_version"] == "1.2"
    assert len(first["items"]) == 10
    second = post(client, {"cursor": first["next_cursor"]})
    db.get(VmCve, CVE).description = "Changed"
    publish(db, feed)
    assert post(client, {"cursor": first["next_cursor"]}) == second
    third = post(client, {"cursor": second["next_cursor"]})
    assert third["next_cursor"] is None
    rows = first["items"] + second["items"] + third["items"]
    assert len(rows) == len({row["key"] for row in rows}) == 25
    assert all(row["asset_id"] == str(asset.id) and row["kev"] is None for row in rows)
    row = rows[0]
    assert "components" not in row and row["zone_marked"] is False
    assert row["risk"] == 80 and row["level"] == "high"
    assert first["coverage"][0]["complete"] is False and not second["coverage"] and not third["coverage"]
    keys = [row["key"], "unknown", row["key"]]
    detail, unknown, repeat = post(client, {"snapshot_id": first["snapshot_id"], "keys": keys}, DETAILS)["items"]
    assert detail == repeat and unknown["status"] == "not_found"
    assert detail["revision"] == row["revision"] and detail["description"] == "Advisory"
    assert detail["floor"] >= 0 and detail["reasons"] and detail["missing"]
    assert detail["risk_view"]["score"] == 80 and detail["risk_view"]["computed_score"] != 80
    assert detail["service_exposed"] is None and detail["vector"] is None
    new = post(client, {"limit": 1000})["items"]
    assert new[0]["key"] == row["key"] and new[0]["revision"] != row["revision"]
    assert new[1]["revision"] == rows[1]["revision"]


def sbom(db, asset, packages=2, status="ready"):
    rows = [
        {
            "vuln_id": CVE,
            "assessment": "vendor_confirmed",
            "bulletin": "ADV-1",
            "package": f"example-{i}",
            "installed_version": "1",
            "fixed_version": "2",
            "purl": f"pkg:rpm/example-{i}@1",
            "extra": "never-export",
        }
        for i in range(packages)
    ]
    rows.extend(
        [
            {"vuln_id": CVE, "package": "candidate", "assessment": "candidate", "bulletin": "ADV-1"},
            {"vuln_id": CVE, "package": "no-bulletin", "assessment": "vendor_confirmed"},
        ]
    )
    scan = HostSbomScan(
        asset_id=asset.id,
        status=status,
        target="old",
        prepared_target="old",
        requested_at=utcnow(),
        scan_at=utcnow(),
        checked=packages,
        components=packages,
        scanned_components=packages,
        sources={"maxpatrol": "available"},
        findings=rows,
    )
    db.add_all([scan, VmSbomConfirmedCve(asset_id=asset.id, cve_id=CVE, risk=99)])
    return scan


def state(db, host, status):
    item = FindingState(
        module="vm",
        scope_id=0,
        key=f"{host.hostname}|{host.ip}|{CVE}",
        status=status,
        risk_until=date(2030, 1, 1) if status == "risk_accepted" else None,
        assignee="never-export",
        reason="never-export",
    )
    db.add(item)
    db.flush()
    db.add(VmFindingStateRef(state_id=item.id, hostname=host.hostname, ip=host.ip, cve_id=CVE))


def test_overlap_multiple_packages_status_and_independent_sbom(feed, db_session, client):
    db = db_session
    host, asset, _ = sample(db, 2)
    state(db, host, "risk_accepted")
    sbom(db, asset)
    other = Asset(name="independent", ip="192.0.2.3")
    db.add(other)
    db.flush()
    sbom(db, other, 101, "partial")
    publish(db, feed)
    page = post(client, {"limit": 100})
    assert len(page["items"]) == 3 and len(page["coverage"]) == 3
    vm, no_packages, independent = page["items"]
    assert vm["source"] == "vm" and vm["risk"] == 80 and vm["sources"] == ["sbom", "vm"]
    assert vm["status"] == "risk_accepted" and vm["risk_until"] == "2030-01-01"
    assert [r["scored"] for r in vm["evidence"]] == [True, False]
    assert len(vm["components"]) == 2 and "components" not in no_packages
    assert independent["source"] == "sbom" and independent["risk"] == 99
    assert independent["components_truncated"] and len(independent["components"]) == 100
    details = post(client, {"snapshot_id": page["snapshot_id"], "keys": [independent["key"], vm["key"]]}, DETAILS)
    assert len(details["items"][0]["components"]) == 101 and len(details["items"][1]["components"]) == 2
    assert all(c["purl"] for c in details["items"][1]["components"])
    assert "never-export" not in str(details) + str(page)


def test_merge_split_mixed_and_orphan_identity(feed, db_session, client):
    db = db_session
    host, a, link = sample(db, 1)
    state(db, host, "risk_accepted")
    b = Asset(name="second", ip="192.0.2.2")
    other = VmHost(hostname="Second", ip=b.ip)
    db.add_all([b, other])
    db.flush()
    db.add_all(
        [
            VmHostCve(host_id=other.id, cve_id=CVE, risk=40),
            AssetObservation(asset_id=b.id, source="vm", source_key="Second|192.0.2.2", seen_at=utcnow()),
        ]
    )
    state(db, other, "false_positive")
    db.query(VmImport).one().pairs = 2

    def rows():
        publish(db, feed)
        return post(client, {"limit": 10})["items"]

    first, second = rows()
    assert second["status"] == "false_positive"
    b.merged_into = a.id
    (merged,) = rows()
    assert merged["key"] == first["key"] and merged["revision"] != first["revision"]
    assert merged["status"] == "mixed" and merged["risk_until"] is None
    b.merged_into = None
    host.ip, host.hostname = "192.0.2.2", "HOST1"
    link.source_key = "HOST1|192.0.2.2"
    changed, unchanged = rows()
    assert changed["key"] == first["key"] and changed["status"] == "new"
    assert changed["revision"] != first["revision"] and unchanged["key"] == second["key"]
    link.gone_at = utcnow()
    orphan, _ = rows()
    assert orphan["mapping"] == "ambiguous" and orphan["asset_id"] is None
    assert orphan["key"] not in (first["key"], second["key"])
    assert rows()[0]["key"] == orphan["key"]
    link.gone_at, link.asset_id = None, b.id
    (moved,) = rows()
    assert moved["key"] == second["key"] and len(moved["evidence"]) == 2


def test_expiry_tamper_and_exposure_revocation(feed, db_session, client, monkeypatch):
    db = db_session
    _host, asset, _ = sample(db, 2)
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "exposure,vm_findings")
    from sqlalchemy import event

    from .test_irp_exposure import publication, snapshot

    second = Asset(name="host2", ip="192.0.2.2")
    db.add(second)
    db.flush()
    db.add(AssetObservation(asset_id=second.id, source="vm", source_key="Host2|192.0.2.2", seen_at=utcnow()))
    snapshot(db, publication(internal=asset.ip, name="HOST1.EXAMPLE.ORG."))
    engine = db.get_bind()
    reads = []

    def count_reads(conn, cursor, statement, params, ctx, many):
        if "FROM radar_nettrace_device" in statement:
            reads.append(1)

    event.listen(engine, "before_cursor_execute", count_reads)
    try:
        publish(db, get_settings())
    finally:
        event.remove(engine, "before_cursor_execute", count_reads)
    assert len(reads) == 1
    page = post(client, {"limit": 1})
    assert page["items"][0]["published"] is True
    payload = {"snapshot_id": page["snapshot_id"], "keys": [page["items"][0]["key"]]}
    assert post(client, payload, DETAILS)["items"][0]["asset"]["publications"]
    cursor = {"cursor": page["next_cursor"]}
    bad = {"cursor": "x" + cursor["cursor"][1:]}
    assert client.post(PAGE, headers=AUTH, json=bad).status_code == 422
    monkeypatch.setenv("STOOLS_IRP_ENRICHMENT_SCOPES", "vm_findings")
    for path, body in [(PAGE, cursor), (DETAILS, payload)]:
        response = client.post(path, headers=AUTH, json=body)
        assert response.status_code == 409 and response.json()["detail"] == "snapshot_expired"
    assert client.post(PAGE, headers=AUTH, json={"limit": 1}).status_code == 503
    publish(db, feed)
    fresh = post(client, {"limit": 1})
    assert fresh["items"][0]["published"] is None
    assert fresh["items"][0]["revision"] != page["items"][0]["revision"]
    payload["snapshot_id"] = fresh["snapshot_id"]
    assert "publications" not in str(post(client, payload, DETAILS))
    monkeypatch.setattr(store, "TTL", timedelta(0))
    assert client.post(PAGE, headers=AUTH, json={"cursor": fresh["next_cursor"]}).status_code == 409
    assert client.post(DETAILS, headers=AUTH, json=payload).status_code == 409


def test_partial_import_never_published_and_writer_is_exclusive(feed, db_session, client):
    import fcntl

    db = db_session
    sample(db, 2)
    good = publish(db, feed)
    with (store._root(feed) / "writer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert publish(db, feed) is None
    job = VmJob(kind="import_vm", status="running", stage="loading")
    db.add(job)
    for status in ("running", "failed", "cancelled", "done"):
        job.status = status
        if status == "done":
            db.query(VmImport).one().pairs = 3
        with pytest.raises(ValueError):
            publish(db, feed)
        assert post(client, {"limit": 1})["snapshot_id"] == good
    assert len(store._files(store._root(feed))) == 1
    assert not (store._root(feed) / "building.tmp").exists()


def test_explicit_clean_import_is_not_proof_and_reappearing_pair(feed, db_session, client):
    db = db_session
    host, _asset, link = sample(db, 1)
    clean = Asset(name="clean")
    db.add(clean)
    db.flush()
    db.add_all(
        [
            AssetObservation(asset_id=clean.id, source="vm", source_key="clean|", seen_at=utcnow()),
            VmHostCoverage(source_key="clean|", observed_at=utcnow()),
            VmHostCoverage(source_key="not-linked|", observed_at=utcnow()),
        ]
    )
    publish(db, feed)
    first = post(client, {"limit": 1})
    second = post(client, {"cursor": first["next_cursor"]})
    assert len(first["coverage"] + second["coverage"]) == 2 and not second["items"]
    assert first["source_states"]["vm"]["unlinked_or_undated"] == 1
    db.get(VmHostCoverage, link.source_key).observed_at = utcnow()
    publish(db, feed)
    replayed = post(client, {"limit": 100})["items"][0]
    assert replayed["revision"] == first["items"][0]["revision"]
    db.query(VmHostCve).delete()
    journal = db.query(VmImport).one()
    journal.pairs = 0
    publish(db, feed)
    empty = post(client, {"limit": 100})
    assert not empty["items"] and empty["complete"]
    assert all(not c["complete"] and c["scan_at"] is None for c in empty["coverage"])
    db.add(VmHostCve(host_id=host.id, cve_id=CVE, risk=80))
    journal.pairs = 1
    publish(db, feed)
    returned = post(client, {"limit": 100})["items"][0]
    assert returned["key"] == replayed["key"] and returned["revision"] == replayed["revision"]


def test_snapshot_byte_limits_and_ordered_retry(feed, db_session, client, monkeypatch):
    from api.routers import irp_vm_feed as api

    db = db_session
    _, asset, _ = sample(db, 10)
    db.get(VmCve, CVE).description = "Ж" * 10000
    publish(db, feed)
    monkeypatch.setattr(api, "MAX_BYTES", 8000)
    page = post(client, {"limit": 10})
    assert 0 < len(page["items"]) < 10
    keys = [r["key"] for r in page["items"]]
    while page["next_cursor"]:
        page = post(client, {"cursor": page["next_cursor"]})
        keys.extend(r["key"] for r in page["items"])
    assert len(set(keys)) == len(keys) == 10
    request = {"snapshot_id": page["snapshot_id"], "keys": keys[:1]}
    assert client.post(DETAILS, headers=AUTH, json=request).status_code == 413
    monkeypatch.setattr(api, "MAX_BYTES", 2_000_000)
    assert len(post(client, request, DETAILS)["items"][0]["description"]) == 10000
    # A single oversized finding cannot be silently skipped on the last page.
    scan = sbom(db, asset, 100)
    scan.findings = [dict(p, package="Ж" * 250) for p in scan.findings]
    publish(db, feed)
    monkeypatch.setattr(api, "MAX_BYTES", 8000)
    initial = post(client, {"limit": 1000})
    assert not initial["items"] and initial["next_cursor"]
    assert client.post(PAGE, headers=AUTH, json={"cursor": initial["next_cursor"]}).status_code == 413


def test_inventory_even_fully_checked_is_not_full_host_coverage(feed, db_session, client):
    from api.modules.vm.services import host_sbom, trivy_scan

    db = db_session
    _, asset, _ = sample(db, 1)
    scan = sbom(db, asset)
    db.flush()
    revision = trivy_scan.with_bulletin_revision(trivy_scan.database_revision(feed.data_dir), feed.data_dir)
    target = host_sbom.current_target(db, asset.id, revision)
    scan.target = scan.prepared_target = target
    publish(db, feed)
    page = post(client, {"limit": 100})
    (inventory,) = (c for c in page["coverage"] if c["source"] == "sbom")
    assert inventory["inventory_checked"] and not inventory["complete"] and inventory["scan_at"]
    scan.status = "partial"
    scan.checked = 1
    publish(db, feed)
    assert all(not c["inventory_checked"] for c in post(client, {"limit": 100})["coverage"])


def test_absence_requires_all_sources_rechecked_synthetic_contract():
    # Positive coverage is a future producer capability. This is a consumer contract example only.
    from api.routers.irp_vm_feed import Coverage

    seen = utcnow()
    fresh = seen + timedelta(hours=1)

    def proof(source, at):
        return Coverage(
            asset_id="42",
            source=source,
            complete=True,
            time_source="scan",
            observed_at=at,
            reason="full_host_scan",
            scan_at=at,
            scan_id="synthetic",
        )

    def sufficient(rows, present=False):
        checked = {r.source for r in rows if r.asset_id == "42" and r.complete and r.scan_at and r.scan_at > seen}
        return not present and {"vm", "sbom"} <= checked

    assert not sufficient([proof("vm", seen), proof("sbom", fresh)])
    assert not sufficient([proof("vm", fresh)])
    assert sufficient([proof("vm", fresh), proof("sbom", fresh)])
    assert not sufficient([proof("vm", fresh), proof("sbom", fresh)], present=True)


def test_full_pass_cost_and_bounds(feed, db_session, client):
    import os
    import resource
    import sys
    import time
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from sqlalchemy import insert, select

    db = db_session
    count = int(os.environ.get("STOOLS_FEED_TEST_HOSTS", "3"))
    cves = [f"CVE-2026-{1000 + i}" for i in range(1000)]
    db.execute(insert(VmCve), [{"cve_id": c, "description": "Синтетическое описание"} for c in cves])
    db.add(VmImport(source="file", hosts=count, pairs=count * 1000, cves=1000))
    for n in range(count):
        host = VmHost(hostname=f"host-{n:05d}", ip="192.0.2.1")
        asset = Asset(name=host.hostname, ip=host.ip)
        db.add_all([host, asset])
        db.flush()
        key = host.hostname + "|" + host.ip
        db.add_all(
            [
                AssetObservation(asset_id=asset.id, source="vm", source_key=key, seen_at=utcnow()),
                VmHostCoverage(source_key=key, observed_at=utcnow()),
            ]
        )
        db.execute(insert(VmHostCve), [{"host_id": host.id, "cve_id": c, "risk": 45} for c in cves])
    db.commit()
    started = Event()
    engine = db.get_bind()

    def build():
        def observe():
            started.set()
            return False

        with db.__class__(engine) as reader:
            return store.rebuild(reader, feed, stopping=observe)

    before = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(build)
        assert started.wait(30)
        t0 = time.monotonic()
        assert db.scalar(select(VmHost.id).limit(1))
        read_ms = (time.monotonic() - t0) * 1000
        sid = future.result()
    built = time.monotonic()
    files = store._files(store._root(feed))
    assert sid and len(files) == 1
    total = bytes_read = pages = covered = largest = 0
    slowest = 0.0
    payload = {"limit": 1000}
    while True:
        t0 = time.monotonic()
        response = client.post(PAGE, headers=AUTH, json=payload)
        slowest = max(slowest, time.monotonic() - t0)
        assert response.status_code == 200 and len(response.content) < 2_000_000
        data = response.json()
        assert data["snapshot_id"] == sid
        largest = max(largest, len(response.content))
        bytes_read += len(response.content)
        pages += 1
        covered += len(data["coverage"])
        for item in data["items"]:
            assert item["cve"] == cves[total % 1000] and item["host"] == f"host-{total // 1000:05d}"
            total += 1
        if data["next_cursor"] is None:
            break
        payload = {"cursor": data["next_cursor"]}
    assert total == 1000 * count and covered == count
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    print(
        f"synthetic pairs={total} pages={pages} bytes={bytes_read} max={largest} rssMiB={rss:.1f} "
        f"cache={files[0].stat().st_size} build={built - before:.3f}s pass={time.monotonic() - built:.3f}s "
        f"slowest={slowest:.3f}s db_probe={read_ms:.2f}ms"
    )


def test_cursor_is_private_to_installation_and_requires_snapshot(feed, tmp_path):
    other = feed.model_copy(update={"data_dir": tmp_path / "independent"})
    for n, settings in enumerate([feed, other], start=1):
        root = store._root(settings)
        root.mkdir(parents=True)
        (root / "installation").write_text(f"{n:064x}")
    position = store.Position(limit=10, snapshot="a" * 32)
    cursor = store.encode(position, feed)
    assert store.decode(cursor, feed) == position
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        store.decode(cursor, other)
    assert exc.value.status_code == 422
    with pytest.raises(HTTPException):
        store.decode(store.encode(store.Position(limit=10), feed), feed)


def test_same_status_different_deadlines_are_not_one_exception(feed, db_session, client):
    db = db_session
    host, asset, _ = sample(db, 1)
    other = VmHost(hostname="different", ip="192.0.2.2")
    db.add(other)
    db.flush()
    db.add_all(
        [
            VmHostCve(host_id=other.id, cve_id=CVE, risk=60),
            AssetObservation(asset_id=asset.id, source="vm", source_key="different|192.0.2.2", seen_at=utcnow()),
        ]
    )
    state(db, host, "risk_accepted")
    state(db, other, "risk_accepted")
    db.query(VmImport).one().pairs = 2
    decision = db.query(FindingState).filter(FindingState.key.startswith("different|")).one()
    decision.risk_until = date(2029, 1, 1)
    publish(db, feed)
    (one,) = post(client, {"limit": 10})["items"]
    assert one["risk_until"] is None
    assert {e["risk_until"] for e in one["evidence"]} == {"2029-01-01", "2030-01-01"}
    decision.due_date = date(2028, 2, 1)
    publish(db, feed)
    (two,) = post(client, {"limit": 10})["items"]
    assert two["revision"] != one["revision"] and two["evidence"][1]["due_date"] == "2028-02-01"


@pytest.mark.parametrize("kind", ["bulk_status", "archive_import", "harbor_sync"])
def test_busy_writer_blocks_publication(feed, db_session, client, kind):
    db = db_session
    host, _, _ = sample(db, 2)
    previous = publish(db, feed)
    db.add(VmJob(kind=kind, status="running", stage="loading"))
    state(db, host, "risk_accepted")
    with pytest.raises(ValueError, match="VM data is changing"):
        publish(db, feed)
    page = post(client, {"limit": 1})
    assert page["snapshot_id"] == previous and page["items"][0]["status"] == "new"


def test_pending_reference_rebuild_keeps_previous_generation(feed, db_session, client):
    from api.modules.vm.sync_models import VmRefSyncState

    db = db_session
    sample(db, 2)
    previous = publish(db, feed)
    db.add(VmRefSyncState(name="nvd", pending_rebuild=True))
    with pytest.raises(ValueError, match="pending"):
        publish(db, feed)
    assert post(client, {"limit": 1})["snapshot_id"] == previous


@pytest.mark.parametrize(("field", "bad"), [("epss", 1.5), ("cvss", -1.0)])
def test_invalid_score_does_not_replace_readable_snapshot(feed, db_session, client, field, bad):
    db = db_session
    sample(db, 2)
    previous = publish(db, feed)
    setattr(db.get(VmCve, CVE), field, bad)
    with pytest.raises(ValueError, match="Invalid CVE"):
        publish(db, feed)
    assert post(client, {"limit": 1})["snapshot_id"] == previous


def test_worker_opt_in_and_expiry_cleanup(feed, db_session, client, monkeypatch):
    from threading import Event

    db = db_session
    sample(db, 3)
    db.commit()
    completed = Event()
    engine = db.get_bind()
    original = store.rebuild

    def once(*args, **kwargs):
        try:
            return original(*args, **kwargs)
        finally:
            completed.set()

    monkeypatch.setattr(store, "rebuild", once)
    disabled = feed.model_copy(update={"irp_enrichment_scopes": "vm"})
    store.start(lambda: db.__class__(engine), disabled)()
    assert not completed.is_set() and not store._root(feed).exists()
    stop = store.start(lambda: db.__class__(engine), feed)
    try:
        assert completed.wait(20)
        first = post(client, {"limit": 1})
    finally:
        stop()
    with db.__class__(engine) as reader:
        assert original(reader, feed) is None
    assert len(store._files(store._root(feed))) == 1
    old = store._created
    monkeypatch.setattr(
        store, "_created", lambda p: old(p) - timedelta(days=4) if p.stem == first["snapshot_id"] else old(p)
    )
    with db.__class__(engine) as reader:
        current = original(reader, feed)
    assert current and current != first["snapshot_id"]
    assert [f.stem for f in store._files(store._root(feed))] == [current]
    assert client.post(PAGE, headers=AUTH, json={"cursor": first["next_cursor"]}).status_code == 409


def test_unrelated_cve_without_host_cannot_disable_publication(feed, db_session, client):
    db = db_session
    sample(db, 1)
    db.add(VmCve(cve_id="CVE-2026-9000", epss=1.5))
    publish(db, feed)
    assert [r["cve"] for r in post(client, {"limit": 10})["items"]] == [CVE]


def test_policy_poll_does_not_repeat_failed_build(feed, db_session, monkeypatch):
    from threading import Event

    polled = Event()
    builds = []
    polls = []
    engine = db_session.get_bind()
    load = store.irp_config.load

    def observe(*args, **kwargs):
        policy = load(*args, **kwargs)
        polls.append(policy.revision)
        if len(polls) >= 3:
            polled.set()
        return policy

    def fail(*args, **kwargs):
        builds.append(1)
        raise RuntimeError

    monkeypatch.setattr(store.irp_config, "load", observe)
    monkeypatch.setattr(store, "rebuild", fail)
    monkeypatch.setattr(store, "POLICY_POLL_SECONDS", 0.05)
    stop = store.start(lambda: db_session.__class__(engine), feed)
    try:
        assert polled.wait(5)
    finally:
        stop()
    assert len(builds) == 1


def test_settings_wake_disabled_worker_revoke_and_rotate(feed, db_session, client, client_as, monkeypatch):
    from threading import Event

    admin = client_as("admin")
    path = "/api/settings/thewasp"

    def save(scopes, token=""):
        revision = admin.get(path).json()["revision"]
        result = admin.put(path, json={"revision": revision, "scopes": scopes, "token": token})
        assert result.status_code == 200

    sample(db_session, 3)
    db_session.commit()
    save(["vm"])
    engine = db_session.get_bind()
    original = store.rebuild
    published = Event()

    def track(*args, **kwargs):
        sid = original(*args, **kwargs)
        if sid:
            published.set()
        return sid

    monkeypatch.setattr(store, "rebuild", track)
    stop = store.start(lambda: db_session.__class__(engine), feed.model_copy(update={"irp_enrichment_scopes": ""}))
    try:
        assert client.post(PAGE, headers=AUTH, json={"limit": 1}).status_code == 403
        save(["vm_findings", "exposure"])
        assert published.wait(12)
        first = post(client, {"limit": 1})
        published.clear()
        save(["vm_findings"])
        assert client.post(PAGE, headers=AUTH, json={"cursor": first["next_cursor"]}).status_code == 409
        assert published.wait(12)
        second = post(client, {"limit": 1})
        assert second["snapshot_id"] != first["snapshot_id"]
        save([])
        assert client.post(PAGE, headers=AUTH, json={"cursor": second["next_cursor"]}).status_code == 403
        published.clear()
        save(["vm_findings"])
        assert client.post(PAGE, headers=AUTH, json={"cursor": second["next_cursor"]}).status_code == 409
        assert published.wait(12)
        third = post(client, {"limit": 1})
        published.clear()
        save(["vm_findings"], "synthetic-feed-replaced")
        assert client.post(PAGE, headers=AUTH, json={"limit": 1}).status_code == 401
        new = {"Authorization": "Bearer synthetic-feed-replaced"}
        assert client.post(PAGE, headers=new, json={"cursor": third["next_cursor"]}).status_code == 422
        assert published.wait(12)
        assert client.post(PAGE, headers=new, json={"limit": 1}).status_code == 200
    finally:
        stop()


def test_revocation_during_build_prevents_publication(feed, db_session, client_as, monkeypatch):
    from threading import Event

    from api.modules.vm.services import irp_feed_build

    sample(db_session, 1)
    db_session.commit()
    admin = client_as("admin")
    engine = db_session.get_bind()
    completed, proceed, ready = Event(), Event(), Event()
    populate, rebuild = irp_feed_build.populate, store.rebuild

    def pause(*args, **kwargs):
        result = populate(*args, **kwargs)
        ready.set()
        assert proceed.wait(12)
        return result

    def track(*args, **kwargs):
        result = rebuild(*args, **kwargs)
        completed.set()
        return result

    monkeypatch.setattr(irp_feed_build, "populate", pause)
    monkeypatch.setattr(store, "rebuild", track)
    stop = store.start(lambda: db_session.__class__(engine), feed)
    try:
        assert ready.wait(12)
        response = admin.put("/api/settings/thewasp", json={"revision": "environment", "scopes": []})
        assert response.status_code == 200
        proceed.set()
        assert completed.wait(12)
        assert not store._files(store._root(feed))
    finally:
        proceed.set()
        stop()
