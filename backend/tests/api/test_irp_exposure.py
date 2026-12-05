from datetime import UTC, datetime

import pytest
from sqlalchemy import event

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.topology_models import HostEndpoint, HostLinkGroup, HostLinkMember
from api.modules.radar.models import NettraceConfig, NettraceDevice, NettraceSnapshot

SEEN = datetime(2026, 12, 5, tzinfo=UTC)


def lookup(db, kind, value):
    from api.routers.irp_exposure import exposure

    db.flush()
    return exposure(db, kind, value)


def host(db, name, ip, **extra):
    asset = Asset(name=name, name_key=name, fqdn=f"{name}.example.test", ip=ip, last_seen=SEEN, **extra)
    db.add(asset)
    db.flush()
    return asset


def group(db, *assets):
    link = HostLinkGroup(name="internal note", actor="operator")
    db.add(link)
    db.flush()
    db.add_all(HostLinkMember(group_id=link.id, asset_id=asset.id) for asset in assets)
    return link.id


def endpoint(db, group_id, kind, address, **extra):
    db.add(HostEndpoint(group_id=group_id, kind=kind, address=address, **extra))


def publication(external="8.8.4.4", internal="10.0.0.7", **extra):
    return {
        "external": external, "internal": internal, "protocol": "tcp", "ports": "443",
        "ingress_interface": "wan", "rule_notes": "hidden notes", **extra,
    }


def snapshot(db, *publications, status="ok", config_generation=1, interfaces=None):
    saved = NettraceSnapshot(
        generation=1, snapshot_set_id="test-snapshot", collected_at=SEEN, snapshot_set={}, device_count=1,
    )
    db.add(saved)
    db.flush()
    device = NettraceDevice(snapshot_id=saved.id, device_id="edge", name="private firewall name", document={
        "publications_meta": {"status": status},
        "publications": list(publications),
        "interfaces": [{"name": "wan", "zone_class": "internet"}] if interfaces is None else interfaces,
    })
    db.add_all([device, NettraceConfig(
        id=1, generation=config_generation, latest_snapshot_id=saved.id, enabled=True,
        url="https://nettrace.example.test", token_encrypted="hidden token",
    )])
    db.flush()
    return device


def test_known_public_ip_without_saved_publication(db_session):
    asset = host(db_session, "public-host", "8.8.8.8")
    status, data, _ = lookup(db_session, "host", "public-host")
    assert status == "ok"
    assert data == {
        "published": None, "truncated": False, "publications": [],
        "hosts": [{
            "id": str(asset.id), "name": asset.name, "fqdn": asset.fqdn, "ip": asset.ip, "role": "direct",
        }],
    }
    assert lookup(db_session, "ip", "10.0.0.254")[:2] == ("not_found", {})


def test_internet_nat_resolves_secondary_ipv6_addresses_both_ways(db_session):
    asset = host(db_session, "internal", "10.0.0.7")
    db_session.add(AssetObservation(
        asset_id=asset.id, source="vm", source_key="internal", ip="10.0.0.7",
        ips=["2001:db8:0000::5"], seen_at=SEEN, extra={},
    ))
    snapshot(db_session, publication(internal="2001:DB8::5/128", ports="443, 80,443,1000-1050",
                                     name="app.example.test"))
    for kind, value, role in (
        ("ip", "8.8.4.4", "nat_target"), ("domain", "internal.example.test", "direct"),
        ("domain", "app.example.test", "nat_target"),
    ):
        status, data, at = lookup(db_session, kind, value)
        assert (status, at) == ("ok", SEEN)
        assert data["published"] is True
        match, = data["hosts"]
        assert (match["id"], match["role"]) == (str(asset.id), role)
        assert data["publications"] == [{
            "address": "8.8.4.4", "name": "app.example.test", "port": None, "ports": "80,443,1000-1050",
            "protocol": "tcp", "source": "radar_nettrace", "seen_at": "2026-12-05T00:00:00Z",
        }]


def test_manual_nat_to_vip_resolves_one_group_without_radar(db_session):
    a = host(db_session, "first", "10.0.0.7")
    b = host(db_session, "second", "10.0.0.8")
    record = host(db_session, "vip-record", "10.0.0.100")
    group_id = group(db_session, a, b)
    endpoint(db_session, group_id, "vip", record.ip, record_asset_id=record.id)
    endpoint(db_session, group_id, "nat", "8.8.4.4", target_ip=record.ip)
    stray = host(db_session, "stray-observation", "10.0.0.22")
    db_session.add(AssetObservation(
        asset_id=stray.id, source="vm", source_key="stray", ip=stray.ip, ips=[record.ip], seen_at=SEEN,
    ))
    for kind, value in (("host", record.name), ("ip", record.ip), ("ip", "8.8.4.4")):
        status, data, _ = lookup(db_session, kind, value)
        assert status == "ok"
        assert data["published"] is None
        assert data["publications"] == []
        assert {(row["id"], row["role"]) for row in data["hosts"]} == {
            (str(a.id), "vip_member"), (str(b.id), "vip_member"),
        }


def test_nettrace_target_vip_and_unrelated_target_are_ambiguous(db_session):
    a = host(db_session, "first", "10.0.0.7")
    b = host(db_session, "second", "10.0.0.8")
    c = host(db_session, "third", "10.1.0.7")
    endpoint(db_session, group(db_session, a, b), "vip", "10.0.0.100")
    endpoint(db_session, group(db_session, c), "vip", "10.1.0.100")
    device = snapshot(db_session, publication(internal="10.0.0.100"))
    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == "ok"
    assert {row["id"] for row in data["hosts"]} == {str(a.id), str(b.id)}
    assert lookup(db_session, "ip", a.ip)[1]["published"] is True
    device.document = {**device.document, "publications": [
        publication(internal="10.0.0.100"), publication(internal="10.1.0.100"),
    ]}
    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == "ambiguous"
    assert {row["id"] for row in data["hosts"]} == {str(a.id), str(b.id), str(c.id)}


@pytest.mark.parametrize("interfaces", [[], [{"name": "wan", "zone_class": "internal"}]])
def test_public_mapping_without_internet_ingress_keeps_published_unknown(db_session, interfaces):
    host(db_session, "internal", "10.0.0.7")
    snapshot(db_session, publication(), interfaces=interfaces)
    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == "ok"
    assert data["published"] is None
    assert data["publications"][0]["port"] == 443


@pytest.mark.parametrize("failure", ["old_generation", "missing", "incomplete", "malformed"])
def test_unusable_configured_snapshot_reports_error(db_session, failure):
    host(db_session, "internal", "10.0.0.7")
    device = snapshot(db_session, publication(),
                      config_generation=2 if failure == "old_generation" else 1,
                      status="no_topology" if failure == "incomplete" else "ok")
    if failure == "missing":
        db_session.get(NettraceConfig, 1).latest_snapshot_id = None
    if failure == "malformed":
        device.document = {**device.document, "publications": {"secret": "hidden data"}}
    assert lookup(db_session, "ip", "10.0.0.7") == ("error", {}, None)


def test_publications_and_vip_members_are_independently_bounded(db_session):
    assets = [host(db_session, f"host-{i}", f"10.0.0.{i}") for i in range(1, 24)]
    endpoint(db_session, group(db_session, *assets), "vip", "10.0.0.100")
    snapshot(db_session, *(publication(internal="10.0.0.100", ports=str(port)) for port in range(100, 125)))
    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == "ok"
    assert data["published"] is True
    assert data["truncated"] is True
    assert len(data["hosts"]) == len(data["publications"]) == 20


def test_subnet_does_not_resolve_to_a_host(db_session):
    asset = host(db_session, "internal", "10.0.0.7")
    snapshot(db_session, publication(internal="10.0.0.0/24"))
    assert lookup(db_session, "ip", asset.ip)[1]["published"] is None
    assert lookup(db_session, "ip", "8.8.4.4")[1]["hosts"] == []


def test_current_saved_snapshot_is_readable_when_the_connection_is_offline(db_session):
    host(db_session, "internal", "10.0.0.7")
    snapshot(db_session, publication())
    config = db_session.get(NettraceConfig, 1)
    config.enabled = False
    config.token_encrypted = ""
    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == "ok"
    assert data["published"] is True


def test_publication_name_is_matched_case_insensitively(db_session):
    host(db_session, "internal", "10.0.0.7")
    snapshot(db_session, publication(name="app.example.test"))
    status, data, _ = lookup(db_session, "domain", "APP.example.TEST.")
    assert status == "ok"
    assert data["publications"][0]["name"] == "app.example.test"


def test_saved_publication_total_must_match_the_device_rows(db_session):
    host(db_session, "internal", "10.0.0.7")
    device = snapshot(db_session, publication())
    device.document = {**device.document, "publications_meta": {"status": "ok", "total": 2}}
    assert lookup(db_session, "ip", "8.8.4.4") == ("error", {}, None)


def test_unrelated_target_after_publication_limit_still_marks_lookup_ambiguous(db_session):
    a = host(db_session, "first", "10.0.0.7")
    b = host(db_session, "second", "10.0.0.8")
    snapshot(db_session,
             *(publication(internal=a.ip, ports=str(port)) for port in range(100, 125)),
             publication(internal=b.ip, ports="150"))
    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == "ambiguous"
    assert data["truncated"] is True
    assert len(data["publications"]) == 20
    assert {row["id"] for row in data["hosts"]} == {str(a.id), str(b.id)}


def test_manual_nat_targets_only_its_configured_group_member(db_session):
    a = host(db_session, "first", "10.0.0.7")
    b = host(db_session, "second", "10.0.0.8")
    record = host(db_session, "nat-record", "8.8.4.4")
    endpoint(db_session, group(db_session, a, b), "nat", record.ip, target_ip="10.0.0.70",
             target_host_id=a.id, record_asset_id=record.id)
    for kind, value in (("ip", record.ip), ("domain", record.fqdn)):
        status, data, _ = lookup(db_session, kind, value)
        assert status == "ok"
        assert data["published"] is None
        assert [(row["id"], row["role"]) for row in data["hosts"]] == [(str(a.id), "nat_target")]


@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_blank_interface_names_are_not_internet_ingress_evidence(db_session, blank):
    host(db_session, "internal", "10.0.0.7")
    snapshot(db_session, publication(ingress_interface=blank),
             interfaces=[{"name": blank, "zone_class": "internet"}])
    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == "ok"
    assert data["published"] is None


@pytest.mark.parametrize("linked", [False, True])
def test_target_resolution_batches_distinct_ips_and_considers_late_groups(db_session, linked):
    targets = [f"10.0.{i // 254}.{i % 254 + 1}" for i in range(500)]
    a = host(db_session, "first", "10.1.0.1", preserved_ips=targets[:-2])
    b = host(db_session, "second", targets[-2])
    for i, target in enumerate(targets[:40], 1):
        endpoint(db_session, group(db_session, a, b), "nat", f"10.2.0.{i}",
                 target_ip=target, target_host_id=a.id)
    if linked:
        endpoint(db_session, group(db_session, a, b), "vip", targets[-1])
    else:
        a.preserved_ips = [*a.preserved_ips, targets[-1]]
    snapshot(db_session, *(publication(internal=target, ports=str(3000 + i)) for i, target in enumerate(targets)))
    db_session.flush()

    reads = 0
    connection = db_session.connection()

    def count_read(conn, cursor, statement, parameters, context, executemany):
        nonlocal reads
        if statement.lstrip().split(maxsplit=1)[0].upper() in {"SELECT", "WITH"}:
            reads += 1

    event.listen(connection, "before_cursor_execute", count_read)
    try:
        status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    finally:
        event.remove(connection, "before_cursor_execute", count_read)

    assert status == ("ok" if linked else "ambiguous")
    assert data["truncated"] is True
    assert len(data["publications"]) == 20
    assert {row["id"] for row in data["hosts"]} == {str(a.id), str(b.id)}
    assert reads < 50


@pytest.mark.parametrize("target_count,expected_status", [(2, "ambiguous"), (1, "error")])
def test_topology_read_limit_applies_per_publication_target(db_session, monkeypatch, target_count, expected_status):
    from api.routers import irp_exposure

    monkeypatch.setattr(irp_exposure, "TOPOLOGY_LIMIT", 3)
    targets = [f"10.1.0.{i + 1}" for i in range(target_count)]
    extra = host(db_session, "extra", "10.0.0.70")
    assets = [host(db_session, f"target-{i}", f"10.0.0.{i}") for i in range(1, 5)]
    for i, asset in enumerate(assets):
        endpoint(db_session, group(db_session, asset, extra), "nat", f"10.2.0.{i + 1}",
                 target_ip=targets[i % target_count], target_host_id=asset.id)
    snapshot(db_session, *(publication(internal=target) for target in targets))

    status, data, _ = lookup(db_session, "ip", "8.8.4.4")
    assert status == expected_status
    if expected_status == "error":
        assert data == {}
    else:
        assert {row["id"] for row in data["hosts"]} == {str(asset.id) for asset in assets}
