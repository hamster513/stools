import hashlib
import ipaddress
import json
from copy import deepcopy

import pytest

from api.modules.ad.core.export import ExportIndex, load_export
from api.modules.assets.core.zone_rules import Rule, rule_matches
from api.modules.assets.services.nettrace_nat import contains
from api.modules.radar.firewall_access import FirewallPolicy
from api.modules.radar.nettrace_client import PathRequest
from api.modules.radar.parser import parse_dump
from api.modules.radar.paths import match_sites, public_source
from api.modules.vm.core.software_match import iter_products
from api.platform.radar_bundle.errors import BundleError
from api.platform.radar_bundle.privacy import CLUSTER_KEY, Masker, verify_native, verify_row
from api.platform.search.policies import applicable_links

KEY = bytes(range(32))
DATE = "2026-01-02T03:04:05+00:00"
SECRET = "synthetic-secret-canary"


@pytest.fixture
def masker():
    return Masker(KEY)


def checked(masker, table, row):
    safe = masker.row(table, row)
    verify_row(table, safe)
    assert SECRET not in json.dumps(safe, ensure_ascii=False)
    return safe


@pytest.mark.parametrize("address", [
    "0.0.0.0", "127.0.0.1", "127.2.3.4", "8.8.8.8", "10.5.6.7", "100.64.0.3", "169.254.1.3",
    "172.28.9.1", "192.168.3.7", "192.0.0.9", "192.0.2.1", "224.0.0.4", "255.255.255.255",
    "::", "::1", "::ffff:8.8.8.1", "2001:db8::19", "2606:4700::1111", "fc00::19", "fe80::5", "ff02::1",
])
def test_address_classes_and_networks(masker, address):
    addr = ipaddress.ip_address(address)
    safe = masker.address(address)
    assert type(safe) is type(addr)
    for attr in ("is_global", "is_private", "is_multicast", "is_reserved", "is_loopback", "is_link_local", "is_unspecified"):
        assert getattr(addr, attr) == getattr(safe, attr)
    if addr.version == 4:
        assert public_source(str(addr)) == public_source(str(safe))
    for bits in (0, addr.max_prefixlen // 2, addr.max_prefixlen - 1, addr.max_prefixlen):
        block = ipaddress.ip_network((addr, bits), strict=False)
        cleaned = ipaddress.ip_network(masker.network(str(block)))
        assert safe in cleaned and cleaned.prefixlen == bits
    if getattr(addr, "ipv4_mapped", None):
        assert safe.ipv4_mapped == masker.address(str(addr.ipv4_mapped))


def test_overlapping_cross_prefix_ranges_preserve_membership_and_order_independence():
    ranges = ["10.3.1.7-10.195.7.14", "10.99.0.1-10.220.9.78", "fc00:3::1-fdff::19"]
    one, two = Masker(KEY), Masker(KEY)
    one.reserve_ranges({"nested": ranges})
    two.reserve_ranges(list(reversed(ranges)))
    for text in ranges:
        out = one.network(text)
        assert out == two.network(text)
        lo, hi = (ipaddress.ip_address(s) for s in text.split("-"))
        for address in (lo - 1, lo, lo + 1, lo + (int(hi) - int(lo)) // 3, hi - 1, hi, hi + 1):
            assert contains(text, address) == contains(out, one.address(str(address)))
    twins = [one.host(f"10.1.3.{i}") for i in range(256)]
    assert len(set(twins)) == len(twins)
    with pytest.raises(BundleError):
        one.reserve_ranges("10.10.0.13-10.220.15.20")


def test_ip_host_bits_are_keyed_and_fixed_source_endpoint_fails_closed():
    one, two = Masker(KEY), Masker(KEY[::-1])
    values = [f"10.21.34.{i}" for i in range(256)]
    first, second = [[m.address(value) for value in values] for m in (one, two)]
    assert len(set(first)) == len(set(second)) == len(values)
    assert [int(x) & 255 for x in first] != [int(x) & 255 for x in second]
    assert all(a != ipaddress.ip_address(value) and b != ipaddress.ip_address(value)
               for value, a, b in zip(values, first, second, strict=True))
    assert (int(one.address("2001:db8:4::123")) & (2**64-1)
            != int(two.address("2001:db8:4::123")) & (2**64-1))
    # An interval crossing a class boundary can pin both ends to their real
    # values. The private export stops instead of serializing those bounds.
    cross = Masker(KEY)
    text = "8.254.1.2-10.12.34.5"
    cross.reserve_ranges(text)
    with pytest.raises(BundleError, match="скрыть исходный адрес"):
        cross.network(text)
    with pytest.raises(BundleError, match="скрыть исходный адрес"):
        cross.address("10.12.34.5")


def test_dns_map_keys_urls_san_and_external_report(masker):
    name, other = "www.org-private.example", "portal.org-private.example"
    url = f"https://{name}/"
    scan = {"target": url, "final_url": f"https://user:{SECRET}@{other}:8443/path-{SECRET}?token={SECRET}#{SECRET}",
            "scan_status": "completed", "started_at": DATE, "skip_reason": None,
            "tls": {"certificate": {"sha256_fingerprint": "a" * 64, "subject": SECRET, "issuer": SECRET,
                                    "subject_alt_names": [name, "*.org-private.example", "IP:8.8.8.8"]},
                    "public_key_bits": 2048, "tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_128_GCM_SHA256",
                    "private_pem": SECRET, "not_after_utc": DATE},
            "http": {"status_code": 302, "redirects": [{"from_url": url, "to_url": f"https://{other}/", "status_code": 302}],
                     "raw_headers": {"Authorization": SECRET}},
            "technologies": [{"name": "nginx", "version": "1.29.4", "evidence": [{"raw": SECRET}]},
                             {"name": SECRET, "version": SECRET}],
            "errors": [SECRET], "pages": [{"target": url + "inside", "http": {"status_code": 200}}],
            SECRET: {SECRET: SECRET}}
    safe = checked(masker, "asset_external_scan_result", {"id": 12, "domain": name, "target": url, "data": scan})
    item = safe["data"]
    assert item["target"] == "https://" + safe["domain"] + "/"
    assert item["technologies"][0]["name"] == "nginx" and item["technologies"][0]["version"] == "1.29.4"
    assert item["http"]["redirects"][0]["to_url"] == f"https://{masker.host(other)}/"
    assert item["tls"]["certificate"]["subject_alt_names"] == [
        safe["domain"], "*." + masker.host("org-private.example"), "IP:" + masker.host("8.8.8.8")]
    assert "a" * 64 not in json.dumps(safe) and masker.omitted_fields >= 4
    assert safe == Masker(KEY).row("asset_external_scan_result", {"id": 12, "domain": name, "target": url, "data": scan})
    assert Masker(KEY[::-1]).host(name) != safe["domain"]
    record = {"owner": name, "type": "A", "values": ["8.8.8.8"], "at": DATE, "status": "ok"}
    dns = {"zone": "org-private.example", "records": {"A " + name: record}, "errors": ["A " + name, "SOA zone"]}
    result = checked(masker, "asset_external_domain", {"name": name, "dns": dns})
    key = "A " + safe["domain"]
    assert result["dns"]["records"][key]["values"] == [masker.host("8.8.8.8")]
    assert result["dns"]["errors"] == [key, "SOA zone"]
    tampered = deepcopy(safe)
    tampered["data"]["pages"][0]["raw_headers"] = {SECRET: SECRET}
    with pytest.raises(BundleError) as err:
        verify_row("asset_external_scan_result", tampered)
    assert SECRET not in str(err.value)


def test_nginx_listener_and_destination_are_shared_with_asset_and_sanitised(masker):
    nginx = "# configuration file /etc/nginx/nginx.conf:\nhttp { server { listen 10.4.1.2:443 ssl; " \
            "server_name www.site.example; location /office/ { proxy_pass https://db.site.example:9443; " \
            f"proxy_set_header Authorization {SECRET}; " + "} } }"
    parsed = parse_dump("front.site.example.conf", nginx)
    doc = checked(masker, "radar_snapshot", {"id": 1, "document": parsed, "filename": SECRET, "sha256": "a" * 64,
                                             "original_encrypted": SECRET})
    server = checked(masker, "radar_server", {"id": 1, "hostname": "front.site.example", "search_text": SECRET})
    assert doc["original_encrypted"] == server["search_text"] == ""
    assert doc["sha256"] != "a" * 64
    catalog = [{"hostname": server["hostname"], "server_id": 1, "snapshot_id": 1, "imported_at": DATE,
                "addresses": [], "sites": doc["document"]["servers"]}]
    matches = match_sites(catalog, masker.host("10.4.1.2"), 443, tls=True)
    assert len(matches) == 1 and matches[0]["domains"] == [masker.host("www.site.example")]
    target = next(r for r in doc["document"]["servers"][0]["routes"] if r["targets"])["targets"][0]
    assert target["host"] == masker.host("db.site.example") and target["port"] == 9443
    with pytest.raises(BundleError):
        verify_row("radar_snapshot", doc | {"sha256": "a" * 64})


def test_firewall_policy_and_path_ids_use_one_map(masker):
    dev = "71e93bcc-b7fd-4e3b-8054-dfe62ce52f05"
    ip1 = "8.4.3.2"
    interface = {"name": "Outside", "zone_class": "internet"}
    pub = {"external": ip1, "internal": "10.1.2.3", "ingress_interface": "Outside",
           "protocol": "tcp", "ports": "443", "nat_rule_id": "nat1", "kind": "static"}
    any_side = {"resolved": True, "truncated": False, "value": "Any", "addresses": []}
    side = {"original": any_side, "translated": any_side | {"value": "Original"}}
    nat = {"id": "nat1", "source": side, "destination": side, "service": "original"}
    raw = {"device": {"id": dev, "name": "edge.example"}, "interfaces": [interface], "rules": [nat], "publications": [pub]}
    device = checked(masker, "radar_nettrace_device", {"device_id": dev, "name": "edge.example", "document": raw})
    cell = {"any": True, "negated": False, "items": []}
    policy = {"id": "policy-one", "kind": "ordered", "name": "policy name", "position": 1,
              "default_action": "deny", "default_action_source": "platform_default"}
    rule = {"rule_id": "allow-one", "policy_id": policy["id"], "name": SECRET, "number": "1", "position": 1,
            "action": "allow", "enabled": True, "complete": True, "conditions": [], "service": cell, "destination": cell,
            "source": {"any": False, "negated": False, "items": [{"kind": "literal", "value": "8.4.3.0/24"}]}}
    def check(pol, rule_, nat_, pub_, iface_):
        return FirewallPolicy({"status": "ok", "policies": [pol], "rules": [rule_]}, [iface_]).publication_access(pub_, nat_)
    source_result = check(policy, rule, nat, pub, interface)
    saved = checked(masker, "radar_publication_access", {"status": "subset", "data": source_result})
    assert saved["data"]["ingress_status"] == "explicit"
    assert saved["data"]["analysis_version"] == source_result["analysis_version"]
    conditional = check(policy, rule | {"conditions": [{"type": "identity"}]}, nat, pub, interface)
    masked = checked(masker, "radar_publication_access", {"status": "unknown", "data": conditional})
    assert masked["data"]["segments"][0]["uncertain_sources"] == [masker.network("8.4.3.0/24")]
    assert saved["data"]["interfaces"] == [device["document"]["interfaces"][0]["name"]]
    pol = checked(masker, "radar_firewall_entry", {"kind": "policy", "ref": policy["id"], "data": policy})
    r = checked(masker, "radar_firewall_entry", {"kind": "rule", "ref": rule["rule_id"], "data": rule})
    assert pol["ref"] == r["data"]["policy_id"]
    doc = device["document"]
    result = check(pol["data"], r["data"], doc["rules"][0], doc["publications"][0], doc["interfaces"][0])
    assert result["status"] == source_result["status"] == "subset"
    assert result["segments"][0]["sources"] == [masker.network("8.4.3.0/24")]
    request = {"source": {"address": ip1, "entry_device_id": dev, "entry_interface": "Outside"},
               "destination": {"address": ip1, "port": 443}, "protocol": "tcp"}
    evaluated = checked(masker, "radar_nettrace_evaluation", {"request": request, "request_hash": SECRET})
    flow = evaluated["request"]
    assert flow["source"]["entry_device_id"] == device["device_id"]
    assert flow["source"]["entry_interface"] == doc["interfaces"][0]["name"] == doc["publications"][0]["ingress_interface"]
    assert PathRequest.model_validate(flow).source.address == masker.host(ip1)
    assert evaluated["request_hash"] == hashlib.sha256(json.dumps(flow, sort_keys=True).encode()).hexdigest()
    groups = {"revision": 2, "groups": [{"name": SECRET, "members": [dev]}]}
    cfg = checked(masker, "app_setting", {"key": "nettrace.groups." + "a" * 48, "value_json": json.dumps(groups)})
    assert cfg["key"] == CLUSTER_KEY and json.loads(cfg["value_json"])["groups"][0]["members"] == [device["device_id"]]


def test_ad_sid_dn_primary_group_and_gpo_inheritance_survive(masker):
    base = "DC=private,DC=example"
    ou = "OU=Branch," + base
    gpo = "CN={a73333a3-a07d-4446-abaf-43cc70ed0f06},CN=Policies," + base
    sid = "S-1-5-21-398877-411227-777123"
    user = {"class": "user", "dn": r"CN=Surname\, Given," + ou, "sam": "sample", "userPrincipalName": "sample@private.example",
            "sid": sid + "-2002", "primaryGroupID": 1901}
    group = {"class": "group", "dn": "CN=Staff," + ou, "sid": sid + "-1901", "member": [user["dn"]]}
    native = {"format": "stools-ad/1", "domain": {"dn": base, "dns_root": "private.example", "sid": sid}, "collected_at": DATE,
              "objects": [user, group, {"dn": ou, "class": "organizationalUnit", "gpLink": f"[LDAP://{gpo};2]"},
                          {"dn": gpo, "class": "groupPolicyContainer", "flags": 0}],
              "principals": {user["sid"]: {"name": "sample", "private": SECRET}}, "sysvol": {SECRET: SECRET}}
    safe = masker.native("ad", native)
    verify_native("ad", safe)
    assert "private" not in json.dumps(safe) and SECRET not in json.dumps(safe)
    clean_user, clean_group, _, clean_policy = safe["objects"]
    assert clean_group["member"] == [clean_user["dn"]]
    assert clean_group["sid"] == f'{safe["domain"]["sid"]}-{clean_user["primaryGroupID"]}'
    assert list(safe["principals"]) == [clean_user["sid"]]
    row = checked(masker, "asset_user_observation", {"source": "ad", "source_key": user["sid"], "data": {"dn": user["dn"]}})
    assert row["source_key"] == clean_user["sid"] and row["data"]["dn"] == clean_user["dn"]
    assert clean_user["dn"].endswith("DC=" + masker.host("private") + ",DC=" + masker.host("example"))
    assert clean_user["userPrincipalName"] == clean_user["sam"] + "@" + safe["domain"]["dns_root"]
    idx = ExportIndex(load_export(json.dumps(safe).encode()))
    assert len(applicable_links(idx, idx.get(clean_user["dn"]), idx.get(clean_policy["dn"]))) == 1


def test_ad_risk_reason_and_scope_survive_without_details_payload(masker):
    snap = checked(masker, "ad_snapshot", {"unchecked_json": "{}"})
    assert snap["unchecked_json"] == "{}"
    snap = checked(masker, "ad_snapshot", {"unchecked_json": json.dumps({SECRET: "unknown"})})
    assert json.loads(snap["unchecked_json"]) == {"omitted": True}
    row = checked(masker, "ad_finding", {"check": "AdminPasswordAge", "details_json": json.dumps({
        "password_age_days": 121, "private": SECRET})})
    assert row["check"] == "AdminPasswordAge" and json.loads(row["details_json"]) == {"password_age_days": 121}


def test_vm_and_ksc_composite_keys_match_their_observations(masker):
    hostname, ip_ = "dev01.sample.example", "10.0.5.11"
    host = checked(masker, "vm_host", {"hostname": hostname, "ip": ip_, "id": 8})
    source_key = hostname + "|" + ip_
    obs = checked(masker, "asset_observation", {"source": "vm", "source_key": source_key, "name": "dev01"})
    assert obs["source_key"] == host["hostname"] + "|" + host["ip"] and host["hostname"].startswith(obs["name"] + ".")
    cve = "CVE-2025-12345"
    finding = checked(masker, "platform_finding_state", {"module": "vm", "key": source_key + "|" + cve})
    assert finding["key"] == obs["source_key"] + "|" + cve
    assert checked(masker, "vm_finding_state_ref", {"hostname": "asset:33"})["hostname"] == "asset:33"
    ksc_host = checked(masker, "ksc_host", {"host_id": "unique-host", "group_path": "Root/Branch"})
    obs = checked(masker, "asset_observation", {"source": "ksc", "source_key": "17:unique-host"})
    native = {"format": "stools-ksc/1", "server": {"name": hostname, "collected_at": DATE},
              "groups": [{"id": 13, "name": "Branch", "parentId": 1, "grp_full_name": "Root/Branch"}],
              "hosts": [{"KLHST_WKS_HOSTNAME": "unique-host", "KLHST_WKS_GROUPID": 13}], "policies": [],
              "effective_policies": {"13": [{"KLPOL_ID": 31, "KLPOL_GROUP_ID": 13}]}}
    safe = masker.native("ksc", native)
    verify_native("ksc", safe)
    assert safe["hosts"][0]["KLHST_WKS_HOSTNAME"] == ksc_host["host_id"] == obs["source_key"].split(":")[1]
    assert safe["groups"][0]["grp_full_name"] == ksc_host["group_path"]
    assert safe["effective_policies"] == native["effective_policies"]


@pytest.mark.parametrize(("kind", "pattern"), [
    ("name_prefix", "Branch"), ("name_contains", "Office"), ("name_glob", "*ff?ce*"),
    ("tag", "green"), ("cidr", "10.12.0.0/16"),
])
def test_selected_network_zone_predicates_have_no_false_edges(masker, kind, pattern):
    original = {"id": 5, "position": 1, "enabled": True, "zone": "External", "match": kind, "value": pattern}
    transformed = checked(masker, "network_zone_rule", original)
    rules = [Rule(**r) for r in (original, transformed)]
    assert all(rule.zone == "External" for rule in rules)
    inputs = [
        {"id": 3, "title": "Branch Office", "tags": ["green"], "implicit_tags": [], "cidr": "10.12.5.0/24"},
        {"id": 4, "title": "Other Site", "tags": ["red"], "implicit_tags": [], "cidr": "10.99.1.0/24"},
    ]
    for row, expected in zip(inputs, (True, False), strict=True):
        result = checked(masker, "network", row)
        for candidate, rule in zip((row, result), rules, strict=True):
            assert rule_matches(rule, title=candidate["title"], tags=candidate["tags"] + candidate["implicit_tags"],
                                cidr=candidate["cidr"]) is expected
    assert inputs[0]["implicit_tags"] == [] and original["match"] == kind


def test_lifecycle_nvd_and_sbom_software_witnesses_remain_linked(masker):
    identity = checked(masker, "asset_os_lifecycle_identity", {"asset_id": 7, "product": "astra", "key": "se/1.7"})
    alias = checked(masker, "asset_os_lifecycle_alias", {"product": "astra", "key": "se/1.7", "cycle": "1.7"})
    assert identity["product"] == alias["product"] == "astra"
    assert identity["key"] == alias["key"] and identity["key"].startswith("se/")
    rhel = checked(masker, "asset_os_lifecycle_identity", {"product": "rhel", "key": "9.4"})
    assert rhel["key"] == "9.4"
    options = {"e4s": {"until": "2028-04-30", "source_url": SECRET}, SECRET: {"until": None}}
    release = checked(masker, "asset_os_lifecycle_release", {"support_options": options})
    entitlement = checked(masker, "asset_os_lifecycle_entitlement", {"program": "e4s"})
    assert release["support_options"] == {entitlement["program"]: {"until": "2028-04-30", "source_url": ""}}
    rule = {"operator": "OR", "negate": False, "cpeMatch": [{
        "criteria": "cpe:2.3:a:private-vendor:private-product:*:*:*:*:*:*:*:*",
        "vulnerable": True, "versionEndExcluding": "3.10", "arbitrary": SECRET,
    }]}
    nvd = checked(masker, "vm_ref_nvd", {"configurations_json": json.dumps([{"nodes": [rule]}])})
    component = checked(masker, "ksc_software", {"vendor_key": "private-vendor", "product_key": "private-product"})
    configs = json.loads(nvd["configurations_json"])
    assert iter_products(configs) == {(component["vendor_key"], component["product_key"])}
    assert configs[0]["nodes"][0]["cpeMatch"][0]["versionEndExcluding"] == "3.10"
    finding = {"vuln_id": "CVE-2024-1234", "package": "private-product", "installed_version": "3.2",
               "fixed_version": "3.10", "assessment": "vendor_confirmed", "bulletin": SECRET}
    saved = checked(masker, "vm_host_sbom_scan", {"findings": [finding], "sources": {"maxpatrol": "available"}})
    assert saved["findings"][0]["package"] == component["product_key"]
    assert saved["findings"][0]["assessment"] == "vendor_confirmed" and saved["findings"][0]["bulletin"]


@pytest.mark.parametrize(("table", "row"), [
    ("radar_server", {"hostname": "raw-name.example", "search_text": ""}),
    ("radar_server", {"hostname": "", "search_text": SECRET}),
    ("radar_nettrace_config", {"enabled": True, "token_encrypted": SECRET}),
    ("radar_snapshot", {"original_encrypted": SECRET}),
    ("asset_external_scan_result", {"data": {"tls": {"certificate": {"subject": SECRET}}}}),
    ("asset_external_domain", {"dns": {"records": {"A " + SECRET: {"type": "A", "owner": SECRET}}}}),
    ("vm_cve", {"cve_id": SECRET}),
    ("app_setting", {"key": SECRET, "value_json": "{}"}),
])
def test_verifier_rejects_unsanitised_material_without_echoing(table, row):
    with pytest.raises(BundleError) as error:
        verify_row(table, row)
    assert SECRET not in str(error.value)


def test_scanfactory_port_observations_share_masked_ip(masker):
    host = '8.4.3.2'
    snapshot = {'ips': [host], 'project': SECRET, 'port_observations': [
        {'ip': host, 'protocol': 'tcp', 'port': 443, 'observed_at': '2026-12-20T13:00:00+00:00'}]}
    safe = checked(masker, 'app_setting', {'key': 'radar.scanfactory.hosts', 'value_json': json.dumps(snapshot)})
    result = json.loads(safe['value_json'])
    record, = result['port_observations']
    assert record['ip'] == result['ips'][0] != host
    assert record['protocol'] == 'tcp' and record['port'] == 443
