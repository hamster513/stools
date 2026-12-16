import datetime as dt
import gzip
import hashlib
import json
from collections import defaultdict

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from api.modules.ad.core.account_groups import account_groups
from api.modules.ad.core.export import AdExport, ExportIndex
from api.modules.ad.models import AdDomain, AdSnapshot
from api.modules.assets.models import (
    Asset,
    AssetExternalDomain,
    AssetExternalDomainIp,
    AssetObservation,
    AssetUser,
    AssetUserHost,
    AssetUserObservation,
    LifecycleAlias,
    LifecycleIdentity,
    LifecycleRelease,
    LifecycleSource,
)
from api.modules.assets.topology_models import HostEndpoint, HostLinkGroup, HostLinkMember
from api.modules.ksc.models import KscHost, KscPolicy, KscPolicyScope, KscServer, KscSnapshot
from api.modules.ksc.software_models import KscSoftware, KscSoftwareInventory
from api.modules.radar.domain_router import MAX_PATHS, domain_routes
from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    NettraceSnapshot,
    RadarServer,
    RadarSnapshot,
)
from api.modules.radar.parser import parse_dump
from api.modules.vm.models import VmCve, VmFindingStateRef, VmHost, VmHostCve
from api.modules.vm.sbom_models import VmSbomConfirmedCve
from api.platform.findings.models import FindingState
from api.platform.radar_bundle.domain_walk import domain_paths
from api.platform.radar_bundle.errors import BundleError
from api.platform.radar_bundle.install import _create_schema
from api.platform.radar_bundle.native_selection import AdDirectory, DirectoryFile
from api.platform.radar_bundle.privacy import Masker
from api.platform.radar_bundle.selection import Selection, topology
from api.platform.search.policies import applicable_links

NOW = dt.datetime(2025, 1, 2, 3, 4, tzinfo=dt.UTC)
DOMAIN = "DC=lab,DC=example"
SID = "S-1-5-21-100-200-300"
SUBJECT = SID + "-1001"
STAFF = "OU=Staff," + DOMAIN
GPO = "CN={00112233-4455-6677-8899-001122334455},CN=Policies,CN=System," + DOMAIN


def _ad():
    user = {"dn": "CN=TestPerson," + STAFF, "class": "user", "sid": SUBJECT, "primaryGroupID": 513}
    group = {"dn": "CN=Operators," + DOMAIN, "class": "group", "sid": SID + "-2000", "member": [user["dn"]]}
    return {"format": "stools-ad/1", "collected_at": NOW.isoformat(),
            "domain": {"dn": DOMAIN, "sid": SID, "dns_root": "lab.example", "netbios": "LAB"},
            "objects": [user, group,
                        {"dn": "CN=Nested," + DOMAIN, "class": "group", "sid": SID + "-2001", "member": [group["dn"]]},
                        {"dn": "CN=Primary," + DOMAIN, "class": "group", "sid": SID + "-513"},
                        {"dn": "CN=Unrelated," + DOMAIN, "class": "user", "sid": SID + "-1234"},
                        {"dn": DOMAIN, "class": "domainDNS"}, {"dn": STAFF, "class": "organizationalUnit", "gpLink": f"[LDAP://{GPO};2]"},
                        {"dn": GPO, "class": "groupPolicyContainer", "displayName": "Policy"}],
            "sysvol": {"synthetic-record-to-exclude": {"x": "never retained"}}}


def _file(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(doc).encode()
    path.write_bytes(gzip.compress(raw))
    return hashlib.sha256(raw).hexdigest()


def test_native_subset_preserves_primary_nested_groups_and_applicable_gpo(tmp_path):
    path = tmp_path / "ad" / "7.json.gz"
    digest = _file(path, _ad())
    saved = DirectoryFile("ad", 7, tmp_path, digest)
    subset = AdDirectory(saved.data).project({SUBJECT})
    assert "sysvol" not in subset
    assert not any("Unrelated" in r["dn"] for r in subset["objects"])
    idx = ExportIndex(AdExport.model_validate(subset))
    membership = account_groups(idx).groups[SUBJECT]
    assert {(item["sid"], item["direct"], item["primary"]) for item in membership} == {
        (SID + "-2000", True, False), (SID + "-2001", False, False), (SID + "-513", True, True)}
    assert [r.enforced for r in applicable_links(idx, idx.by_sid[SUBJECT], idx.get(GPO))] == [True]
    path.write_bytes(gzip.compress(b"{}"))
    with pytest.raises(BundleError, match="изменился"):
        saved.check()
    with pytest.raises(BundleError, match="контрольная сумма"):
        DirectoryFile("ad", 7, tmp_path, digest)
    with pytest.raises(BundleError, match="отсутствует"):
        DirectoryFile("ad", 8, tmp_path, digest)


def test_domain_path_evidence_includes_routes_beyond_interactive_page():
    site = {"names": ["web.example"], "listen": ["443 ssl"],
            "routes": [{"match": f"/{n}", "action": "static"} for n in range(MAX_PATHS + 4)]}
    catalog = [{"hostname": "proxy", "snapshot_id": 1, "addresses": [], "sites": [site], "streams": []}]
    sources = [{"hostname": "proxy", "snapshot_id": 1}]
    paths, missing = domain_paths("web.example", sources, catalog)
    assert not missing and sum(1 for _ in paths) == MAX_PATHS + 4
    page = domain_routes("web.example", sources, catalog)
    assert len(page["paths"]) == MAX_PATHS and page["truncated"]


def _add(db, obj):
    db.add(obj)
    db.flush()
    return obj


def _ksc(db, root, asset):
    server = _add(db, KscServer(name="ksc.lab.example"))
    snap = _add(db, KscSnapshot(server_id=server.id, source="file", collected_at=NOW, history_counts={}))
    host = "2f9cd652-effe-46fb-abc1-14d698efeb4b"
    _add(db, AssetObservation(asset_id=asset.id, source="ksc", source_key=f"{server.id}:{host}", seen_at=NOW))
    _add(db, KscHost(snapshot_id=snap.id, host_id=host, name="peer", fqdn="peer.lab.example", group_id=5, group_path="Root/Web"))
    _add(db, KscHost(snapshot_id=snap.id, host_id="separate-host", name="elsewhere", group_id=9, group_path="Elsewhere"))
    _add(db, KscPolicy(snapshot_id=snap.id, policy_id=25, name="Endpoints", group_id=1, active=True))
    _add(db, KscPolicyScope(snapshot_id=snap.id, policy_id=25, group_id=5, group_path="Root/Web", own=False))
    inventory = _add(db, KscSoftwareInventory(snapshot_id=snap.id, host_id=host, host_name="peer", status="complete"))
    _add(db, KscSoftware(inventory_id=inventory.id, name="nginx", version="1.28", raw_json="{}"))
    doc = {"format": "stools-ksc/1", "server": {"name": server.name, "collected_at": NOW.isoformat()},
           "groups": [{"id": 1, "name": "Root"}, {"id": 5, "parentId": 1, "name": "Web"}, {"id": 9, "name": "Elsewhere"}],
           "hosts": [{"KLHST_WKS_HOSTNAME": host, "KLHST_WKS_GROUPID": {"type": "int", "value": 5}}],
           "policies": [{"KLPOL_ID": 25, "KLPOL_DN": "Endpoints", "KLPOL_GROUP_ID": 1}],
           "effective_policies": {"5": [{"KLPOL_ID": 25, "KLPOL_GROUP_ID": 1}], "9": [{"KLPOL_ID": 26}]},
           "policy_contents": {"25": {"marker": "unrelated source content"}}}
    snap.sha256 = _file(root / "ksc" / f"{snap.id}.json.gz", doc)


def test_dossier_closure_routes_and_native_fingerprints_survive_database_roundtrip(migrated_database, tmp_path):
    mask = Masker(b"static key for synthetic tests only")
    with Session(migrated_database) as db:
        proxy = _add(db, Asset(name="proxy", fqdn="proxy.lab.example", ip="10.88.0.3"))
        node = _add(db, Asset(name="service", fqdn="service.lab.example", ip="10.88.1.1"))
        peer = _add(db, Asset(name="peer", ip="10.88.1.2"))
        other = _add(db, Asset(name="isolated", ip="10.99.1.9"))
        user = _add(db, AssetUser(sid=SUBJECT, domain="lab.example", sam="TestPerson"))
        _add(db, AssetUserHost(user_id=user.id, asset_id=peer.id, source="ksc", kind="session", seen_at=NOW))
        link = _add(db, HostLinkGroup(name="pool", actor="operator"))
        _add(db, HostLinkMember(group_id=link.id, asset_id=node.id))
        _add(db, HostLinkMember(group_id=link.id, asset_id=peer.id))
        _add(db, HostEndpoint(group_id=link.id, address="10.88.1.254", kind="vip"))
        domain = _add(db, AdDomain(dns_root="lab.example", dn=DOMAIN, sid=SID))
        snap = _add(db, AdSnapshot(domain_id=domain.id, source="file", collected_at=NOW, history_counts={}))
        snap.sha256 = _file(tmp_path / "ad" / f"{snap.id}.json.gz", _ad())
        _add(db, AssetUserObservation(user_id=user.id, source="ad", source_key=SUBJECT,
                                      data={"domain_id": domain.id}, seen_at=NOW))
        vm = _add(db, VmHost(hostname="peer", ip=peer.ip))
        cve = _add(db, VmCve(cve_id="CVE-2025-10001"))
        _add(db, VmHostCve(host_id=vm.id, cve_id=cve.cve_id, risk=87))
        key = f"peer|{peer.ip}"
        _add(db, AssetObservation(asset_id=peer.id, source="vm", source_key=key, seen_at=NOW))
        state = _add(db, FindingState(module="vm", scope_id=0, status="accepted", key=key + "|" + cve.cve_id))
        _add(db, VmFindingStateRef(state_id=state.id, hostname="peer", ip=peer.ip, cve_id=cve.cve_id))
        _add(db, VmSbomConfirmedCve(asset_id=node.id, cve_id=cve.cve_id, risk=70))
        sbom_key = f"asset:{node.id}"
        sbom_state = _add(db, FindingState(module="vm", scope_id=0, status="accepted", key=f"{sbom_key}|{node.ip}|{cve.cve_id}"))
        _add(db, VmFindingStateRef(state_id=sbom_state.id, hostname=sbom_key, ip=node.ip, cve_id=cve.cve_id))
        _add(db, LifecycleSource(id="lab-support", checked_at=NOW, last_success_at=NOW, source_url=""))
        _add(db, LifecycleRelease(product="astra", cycle="1.7", source_id="lab-support", last_seen_at=NOW,
                                  source_url="", state="eol", extension="none"))
        _add(db, LifecycleAlias(product="astra", key="se/1.7", cycle="1.7"))
        _add(db, LifecycleIdentity(asset_id=proxy.id, product="astra", key="se/1.7", version_reported=True))
        _ksc(db, tmp_path, peer)
        server = _add(db, RadarServer(hostname=proxy.fqdn))
        doc = parse_dump(proxy.fqdn + ".conf", "http { server { listen 10.88.0.3:443 ssl; server_name published.lab.example; "
                         "location / { proxy_pass https://10.88.1.254:8443; } } }")
        nginx = _add(db, RadarSnapshot(server_id=server.id, filename=proxy.fqdn + ".conf", document=doc,
                                        sha256="a" * 64, original_encrypted=""))
        server.latest_snapshot_id = nginx.id
        external = _add(db, AssetExternalDomain(name="published.lab.example", checked_at=NOW, verified_at=NOW, dns={},
                                                sources=[{"hostname": proxy.fqdn, "snapshot_id": nginx.id}]))
        _add(db, AssetExternalDomainIp(domain=external.name, address="203.0.113.7"))
        firewall = "00112233-4455-4677-8899-001122334455"
        saved = _add(db, NettraceSnapshot(generation=2, snapshot_set_id=firewall, snapshot_set={}, collected_at=NOW))
        _add(db, NettraceSnapshot(generation=1, snapshot_set_id="44f97838-fa47-4a08-835e-4ac776b51003",
                                 snapshot_set={}, collected_at=NOW - dt.timedelta(days=900)))
        _add(db, NettraceConfig(id=1, generation=2, latest_snapshot_id=saved.id, url="https://source.invalid"))
        pubs = [{"external": "203.0.113.7", "internal": proxy.ip, "kind": "static", "protocol": "tcp",
                 "ports": str(port), "nat_rule_id": firewall} for port in (443, 8443)]
        _add(db, NettraceDevice(snapshot_id=saved.id, device_id=firewall, name="firewall",
                                document={"rules": [{"id": firewall, "service": "Original"}], "publications": pubs,
                                          "interfaces": [], "publications_meta": {"status": "ok"}}))
        sel = Selection(db, tmp_path, mask)
        records = defaultdict(list)
        for table, row in sel.rows():
            records[table].append(row)
        assert {r["id"] for r in records["asset"]} == {proxy.id, node.id, peer.id}
        assert other.id not in sel.keys["asset"]
        assert [r["id"] for r in records["asset_user"]] == [user.id]
        assert [r["risk"] for r in records["vm_host_cve"]] == [87]
        assert len(records["vm_finding_state_ref"]) == 2 and len(records["platform_finding_state"]) == 2
        assert {r["generation"] for r in records["radar_nettrace_snapshot"]} == {1, 2}
        assert len(records["ksc_host"]) == len(records["ksc_policy_scope"]) == len(records["ksc_software"]) == 1
        source = topology(db, tmp_path, mask)
        assert source["domain.path"]["count"] and source["asset.risk"]["count"] == 2
        assert source["ksc.native_policy"]["count"] == 1
        assert source["ad.effective_policy"]["count"] == 1 and source["ad.native_membership"]["count"] == 3
        assert source["publication.service"]["count"] == 2 and source["publication.destination"]["count"] == 1
        assert source["publication.unresolved"]["count"] >= 1
        target = tmp_path / "target"
        for module, snapshot_id, document in sel.native():
            if module == "ksc":
                assert {r["id"] for r in document["groups"]} == {1, 5}
                assert "policy_contents" not in document
            _file(target / module / f"{snapshot_id}.json.gz", document)
        _create_schema(db, "slice_selection_test")
        db.expunge_all()
        for table, rows in records.items():
            db.execute(text(f'INSERT INTO "{table}" SELECT * FROM jsonb_populate_recordset(NULL::"{table}", CAST(:v AS jsonb))'),
                       {"v": json.dumps(rows)})
        assert topology(db, target, None) == source
        db.execute(text("UPDATE asset_user_host SET active = NOT active"))
        assert topology(db, target, None)["asset_user_host"] != source["asset_user_host"]
        orphan = {**records["asset"][0], "id": 900001, "name": "", "name_key": "", "fqdn": "", "ip": "", "preserved_ips": []}
        db.execute(text("INSERT INTO asset SELECT * FROM jsonb_populate_record(NULL::asset, CAST(:v AS jsonb))"),
                   {"v": json.dumps(orphan)})
        with pytest.raises(BundleError, match="вне связей среза в таблице asset"):
            topology(db, target, None)
