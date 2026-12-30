"""Portable fields for the Radar diagnostic slice. Every nested object has its own schema."""


def fields(**types):
    return {name: kind for kind, names in types.items() for name in names.split()}


def many(kind):
    return [kind]


def one_of(words):
    return frozenset(words.split())

RHEL_PROGRAMS = one_of("eus enhanced_eus e4s els elcp ll")

# Values outside these vocabularies are replaced with opaque labels on export.
# The verifier accepts only vocabulary members and such labels.
PROTOCOL = one_of("tcp udp sctp icmp icmp6 icmpv6 ip ipv4 ipv6 gre esp ah any other http https tls ssl")
STATUS = one_of(
    "ok empty error failed skipped completed partial aborted pending success stale active inactive new unknown "
    "ready running done checking queued collecting no_scope unavailable no_snapshot no_topology unsupported_platform "
    "all subset blocked allowed conditional mixed none allow deny warn warning expired valid expiring verified "
    "trusted untrusted nxdomain resolved unresolved open closed suppressed accepted resolved fixed ignored "
    "in_progress in_work reopened risk_accepted false_positive mitigated accepted_risk confirmed affected unaffected missing Info "
    "low medium high critical info informational informational_only healthy protected unprotected online offline "
    "complete fresh found not_found both match mismatch matched candidate any yes no true false disabled enabled "
    "source unavailable present absent inherited manual automatic ad ksc vm dns inventoryfeed racktables imported "
    "claim cancelled canceled partial failed not_checked not_collected unreachable not_applicable unsupported "
    "unknown_agent no_data waiting current historical eol extended supported limited unsupported near_eol "
    "Critical High Medium Low None Informational NETWORK ADJACENT_NETWORK ADJACENT LOCAL PHYSICAL NONE SINGLE "
    "MULTIPLE REQUIRED UNCHANGED CHANGED HIGH MEDIUM LOW N A L P R H U C remote webapps hardware dos "
    "excellent great good normal average low manual network adjacent local physical linux windows unix "
    "internet internal dmz external intranet trusted untrusted automatic source direct default api ldap "
    "file upload collector powershell online offline ssh group user computer host local_group domain_group "
    "global universal local domain vip nat owner session membership gpo gpp applies administrator "
    "full standard entitlement subscription esu supported unknown expired ended extended merged alias "
    "policy object rule group role cluster node security distribution builtin profile import sync "
    "cadence detected verified introduced analyzing assessed fetched inventoried vulnerable clear"
)
ACTION = one_of("proxy return static status unknown drop deny reject allow accept block continue jump log permit redirect "
                "source_nat destination_nat twice_nat twice identity snat dnat dynamic hide original network service "
                "literal ref range host group ordered inline platform_default explicit policy_default default address "
                "internet intranet internal external dmz unknown tcp udp any other manual auto object section "
                "Automatic Static Identity Dynamic NAT Add Remove Replace Update add remove replace update "
                "site server http stream location inherited parent local global inline_layer unresolved")
AD_CLASSES = one_of("computer user group organizationalUnit domainDNS groupPolicyContainer site container person domain")
SCAN_ERRORS = one_of(
    "page_collection_limit page_collection_partial resource_non_200 browser_resource_limit browser_broker_timeout "
    "total_byte_limit site_byte_limit body_limit_exceeded script_body_limit_exceeded request_budget_exhausted "
    "duration_limit interrupted redirect_out_of_scope redirect_loop redirect_limit redirect_invalid_url "
    "redirect_location_missing invalid_url destination_out_of_scope dns_error non_200_response non_html_response "
    "body_unavailable request_failed js_budget_or_rate_stop tls_unverified SSLCertVerificationError TimeoutError "
    "URLError OSError invalid_content_encoding unsupported_content_encoding tool_error adaptive_tool_error "
    "replay_timeout replay_failed invalid_replay_json tool_unavailable network_namespace_unavailable script_count_limit"
)
RR_TYPES = one_of("A AAAA NS CNAME MX SOA PTR")
NGINX_ACTION = one_of("proxy return static status unknown")
SOURCE = one_of("vm ad ksc dns radar racktables inventoryfeed manual import imported file upload sync ldap online offline "
                "collector powershell script api dns_inventory server inventory network auto external none rule")
AD_DOMAIN = fields(sid="sid", host="dns_root netbios", dn="dn configuration_dn schema_dn")
AD_OBJECT = fields(
    dn="dn manager", sid="sid", user="sam userPrincipalName mail", label="name cn displayName",
    host="dNSHostName", os="operatingSystem", version="operatingSystemVersion",
    rid="primaryGroupID", integer="flags gpOptions uac", gplink="gpLink",
) | {"class": AD_CLASSES, "member": many("dn")}
NATIVE = {
    "ad": fields(date="collected_at") | {
        "format": one_of("stools-ad/1"), "domain": AD_DOMAIN, "objects": many(AD_OBJECT),
        "principals": "principals",
    },
    "ksc": {
        "format": one_of("stools-ksc/1"), "server": fields(host="name", date="collected_at"),
        "groups": many(fields(native_int="id parentId", label="name", path="grp_full_name")),
        "hosts": many(fields(kschost="KLHST_WKS_HOSTNAME", native_int="KLHST_WKS_GROUPID",
                             host="KLHST_WKS_FQDN KLHST_WKS_DN")),
        "policies": many(fields(native_int="KLPOL_ID KLPOL_GROUP_ID", label="KLPOL_DN")),
        "effective_policies": "effective_policies",
    },
}

NGINX_SETTING = "nginx_setting"
NGINX_TARGET = fields(endpoint="address", host="host", port="port", flag="local dynamic", params="parameters",
                      filename="file", integer="line")
NGINX_ROUTE = fields(route="match removed_prefix", destination="destination", filename="file", integer="line") | {
    "parents": many("route"), "action": NGINX_ACTION, "settings": many(NGINX_SETTING), "targets": many(NGINX_TARGET),
}
NGINX_SITE = fields(integer="id line", filename="file") | {
    "names": many("host"), "listen": many("listen"), "exposure": STATUS, "settings": many(NGINX_SETTING),
    "routes": many(NGINX_ROUTE),
}
NGINX = fields(host="hostname", integer="parser_version") | {
    "exposure": STATUS, "servers": many(NGINX_SITE), "warnings": many("text"),
    "streams": many(fields(destination="destination", filename="file", integer="line")
                    | {"listen": many("listen"), "targets": many(NGINX_TARGET)}),
    "sources": many(fields(filename="path") | {"directives": many(NGINX_SETTING)}),
    "server_addr_hints": many(fields(ip="ip", filename="file", integer="line")),
    "http_contexts": many(fields(filename="file", integer="line") | {"settings": many(NGINX_SETTING)}),
    "wallarm": fields(flag="includes_complete") | {"modules": many(NGINX_SETTING)},
}

DEVICE = fields(uid="id", host="name hostname", ip="ip management_ip", product="platform vendor model", version="version")
SNAPSHOT = fields(uid="id", label="name", date="collected_at created_at timestamp", version="version")
META = fields(setid="snapshot_set_id", integer="total count limit offset", flag="complete truncated has_more") | {
    "device": DEVICE, "snapshot": SNAPSHOT, "policy_source": SNAPSHOT, "status": STATUS,
    "incomplete_reasons": many("text"), "warnings": many("text"),
}
SET_ENTRY = {"device": DEVICE, **dict.fromkeys(
    ("policy_source", "policy_snapshot", "topology_snapshot", "topology_source"), SNAPSHOT)}
SNAPSHOT_SET = fields(setid="id", date="collected_at created_at") | {"devices": many(SET_ENTRY)}
INTERFACE = fields(iface="name interface", label="zone zone_name vrf", ip="ip", network="network", subnet="subnet",
                   integer="vlan mtu", flag="enabled up") | {"zone_class": STATUS, "type": ACTION}
NAT_ADDRESS = fields(addressvalue="value", flag="resolved truncated") | {"addresses": many("network")}
NAT_SIDE = dict.fromkeys(("original", "translated"), NAT_ADDRESS)
NAT_RULE = fields(uid="id", integer="order position", iface="interface ingress_interface egress_interface", label="name",
                  service="service", flag="enabled") | {
    "type": ACTION, "kind": ACTION, "protocol": PROTOCOL, "source": NAT_SIDE, "destination": NAT_SIDE,
}
PUBLICATION = fields(uid="nat_rule_id id", iface="ingress_interface egress_interface interface", label="name",
                     addressvalue="external internal", service="ports service", integer="order nat_order",
                     flag="resolved truncated") | {"kind": ACTION, "protocol": PROTOCOL, "status": STATUS}
CELL_ITEM = fields(uid="id", literal="value", label="name") | {"kind": ACTION, "type": ACTION}
PORT_SPEC = fields(flag="any") | {"ranges": many(many("port"))}
FW_OBJECT = fields(uid="id platform_uid", label="name", literal="value", flag="complete in_cycle") | {
    "kind": ACTION, "type": ACTION, "members": many(CELL_ITEM),
    "protocol": PROTOCOL, "source_ports": PORT_SPEC, "destination_ports": PORT_SPEC,
    "incomplete_reasons": many("text"),
}
CELL = fields(flag="negated any complete") | {"items": many(CELL_ITEM)}
FW_RULE = fields(uid="rule_id parent_rule_id policy_id target_policy_id platform_uid", label="name", numberlabel="number",
                 integer="position", flag="enabled complete") | {
    "action": ACTION, "source": CELL, "destination": CELL, "service": CELL, "incomplete_reasons": many("text"),
    "conditions": many({"type": ACTION}), "type": ACTION,
}
FW_POLICY = fields(uid="id", label="name", integer="position") | {
    "kind": ACTION, "default_action": ACTION, "default_action_source": ACTION,
}
FIREWALL = {"status": STATUS, "objects_meta": META, "rules_meta": META, "objects": many(FW_OBJECT),
            "policies": many(FW_POLICY), "rules": many(FW_RULE)}
NETTRACE_DOCUMENT = {
    "device": DEVICE, "interfaces": many(INTERFACE), "rules": many(NAT_RULE), "publications": many(PUBLICATION),
    "interfaces_meta": META, "rules_meta": META, "publications_meta": META, "firewall": FIREWALL,
}
ACCESS_RULE = fields(uid="rule_id policy_id", label="name layer", numberlabel="number") | {"action": ACTION}
ACCESS_SEGMENT = {
    "protocol": PROTOCOL, "status": STATUS, "ports": "service",
    **{key: many("network") for key in ("sources", "exclusions", "uncertain_sources", "uncertain_exclusions")},
    "rule_ids": many("uid"), "reasons": many("text"), "rules": many(ACCESS_RULE),
}
ACCESS = fields(integer="analysis_version", text="reason", label="package", uid="snapshot_id", date="collected_at") | {
    "status": STATUS, "segments": many(ACCESS_SEGMENT), "interfaces": many("iface"),
    "ingress_status": one_of("explicit inferred ambiguous unknown"),
    "snapshot": SNAPSHOT, "policy_source": SNAPSHOT,
}
FLOW = fields(ip="address", uid="entry_device_id", iface="entry_interface", port="port")
REQUEST = {"source": FLOW, "destination": FLOW, "protocol": PROTOCOL}
PACKET = fields(ip="source_ip destination_ip source_address destination_address source destination",
                port="source_port destination_port") | {"protocol": PROTOCOL}
HOP = fields(iface="ingress_interface egress_interface entry_interface exit_interface", integer="index",
             uid="rule_id nat_rule_id", text="reason") | {
    "device": DEVICE, "snapshots": {"topology": SNAPSHOT, "policy": SNAPSHOT}, "packet_before": PACKET, "packet_after": PACKET,
    "verdict": STATUS, "warnings": many("text"),
}
RESPONSE = fields(setid="snapshot_set_id", flag="complete truncated") | {
    "verdict": STATUS, "request": REQUEST, "snapshots": many(SET_ENTRY),
    "paths": many({"hops": many(HOP), "verdict": STATUS, "warnings": many("text"), "reason": "text"}),
    "warnings": many("text"), "incomplete_reasons": many("text"),
}

CERTIFICATE = fields(date="not_before_utc not_after_utc", text="issuer subject certificate_error verification_error",
                     fingerprint="sha256_fingerprint", version="version", product="cipher protocol tls_version",
                     flag="subject_alt_names_truncated", integer="public_key_bits cipher_bits",
                     tlsid="signature_algorithm public_key_algorithm cipher_suite") | {
    "verification_status": STATUS, "subject_alt_names": many("san"), "extended_key_usage": many("tlsid"),
}
TLS = CERTIFICATE | {"certificate": CERTIFICATE, "verified": "flag", "hostname_match": "flag"}
REDIRECT = fields(url="from_url to_url", integer="status_code")
TECH_PROOF = fields(url="resource page map url", version="version", flag="transport_verified", presence="matched",
                    number="weight confidence", text="signal") | {
    "source": one_of("whatweb whatweb_fast enthec wappalyzer retirejs browser header html_meta tool"),
    "kind": one_of("runtime file source_map page_signature dom"), "type": one_of("tool_match signature regex browser"),
}
TECH = fields(technology="name category", product="vendor", version="version", text="confidence", label="id",
              integer="confidence_score version_confidence", flag="inferred") | {
    "sources": many(TECH_PROOF["source"]), "confidence_level": STATUS, "evidence": many(TECH_PROOF),
    "versions": many("version"), "version_conflicts": many("version"),
    "version_observations": many(TECH_PROOF),
}
HTTP = fields(integer="status_code", url="final_url", text="title") | {"redirects": many(REDIRECT)}
SITE_RESULT = fields(integer="input_index", url="target final_url", skip="skip_reason",
                     date="started_at finished_at") | {
    "scan_status": STATUS, "http": HTTP, "tls": TLS, "technologies": many(TECH), "errors": many(SCAN_ERRORS),
    "unknown_components": many("text"),
    "scan_metrics": fields(integer="requests responses errors redirects total success failed http_requests bytes_downloaded duration_ms",
                          flag="browser_used"),
    "tools": {}, "resource_requests": many(fields(url="url", integer="status_code") |
             {"status": STATUS, "error": SCAN_ERRORS, "skipped": SCAN_ERRORS, "tls": TLS}),
}
REPORTS = fields(uid="scan_id", version="schema_version scanner_version", date="started_at finished_at",
                 integer="http_requests bytes_downloaded") | {
    "scan_status": STATUS, "errors": many("text"),
}
MANIFEST = fields(uid="bundle_id run_id", date="created_at started_at finished_at") | {
    "schema": one_of("stools.external-domains.collection/v1 stools.external-domains.results/v1"),
    "domains": many("host"), "targets": many("url"), "reports": many("filename"),
    "scanner_sha256": {},  # The package does not carry source files or their hashes.
}
SCANFACTORY = fields(label="project", flag="complete", date="imported_at") | {
    "ips": many("ip"),
    "port_observations": [{"ip": "ip", "port": "port", "observed_at": "date", "protocol": frozenset({"tcp", "udp"})}],
}
CLUSTERS = fields(integer="revision") | {"groups": many(fields(label="name") | {"members": many("uid")})}
WEIGHTS = fields(number="prior_epss cvss_missing reach_unknown") | {
    "p_exdb": fields(number="remote webapps local hardware dos"),
    "p_msf": fields(number="excellent great good normal average low manual"),
    "reach": fields(number="network_internet network_internal adjacent local"),
    "value": fields(number="conf_bonus inet_bonus") | {"criticality": fields(number="Critical High Medium Low None")},
    "levels": fields(integer="medium high critical"),
}
VM_SETTINGS = fields(integer="threshold attack_min_risk") | {"weights": WEIGHTS, "score_model": one_of("priority-v2")}

EXTRA = fields(integer="domain_id server_id group_id cve_count", dn="dn manager", user="sam upn mail",
               sid="sid manager_sid", host="domain fqdn hostname", label="display_name department title owner_unresolved",
               os="os os_name", version="os_version", path="group_path", date="last_logon",
               flag="enabled laps dc agent_alive users_collected package_inventory docker_inventory active") | {
    "tags": many("label"), "components": many("label"), "session_groups": many("user"),
    "cluster": STATUS, "zone": "zone", "groups": "label", "protection": STATUS,
}
DATES = fields(date="created_at updated_at")
ASSET_TIMES = DATES | fields(date="first_seen last_seen")
SEVERITY = {"severity": STATUS, "severity_original": STATUS}
FINDING = fields(integer="id snapshot_id", findingkey="key", label="check", flag="allowlisted",
                 emptyjson="details_json", text="target") | SEVERITY
FILE_SNAPSHOT = fields(integer="id findings", date="collected_at imported_at", text="collector",
                       filename="filename", empty="sha256", emptyjson="stats_json", version="analyzer_version") | {
    "source": SOURCE, "history_counts": {},
}
HOST = fields(host="name fqdn domain", ip="ip", os="os")
VM_VECTOR = {name: STATUS for name in ["v3_av", "v3_pr", "v3_ui", "v2_av", "v2_ac", "v2_au"]}
TABLES = {
    "radar_server": fields(integer="id latest_snapshot_id", host="hostname", search="search_text"),
    "radar_snapshot": fields(integer="id server_id", filename="filename", date="imported_at", digest="sha256",
                             empty="original_encrypted") | {"document": NGINX},
    "radar_nettrace_config": fields(integer="id generation latest_snapshot_id", empty="url token_encrypted ca_pem",
                                   off="enabled", date="synced_at", null="next_request_at next_evaluation_at"),
    "radar_nettrace_snapshot": fields(integer="id generation device_count", setid="snapshot_set_id", date="collected_at")
                              | {"snapshot_set": SNAPSHOT_SET, "warnings": many("text")},
    "radar_nettrace_device": fields(integer="id snapshot_id", uid="device_id", host="name") | {"document": NETTRACE_DOCUMENT},
    "radar_firewall_entry": fields(integer="device_row_id ordinal", uid="ref") | {
        "kind": one_of("policy object rule"), "data": "firewall_entry"},
    "radar_publication_access": fields(integer="device_row_id publication_index") | {"status": STATUS, "data": ACCESS},
    "radar_nettrace_evaluation": fields(integer="id generation cache_source_id", null="run_id", date="created_at finished_at",
                                       digest="request_hash", setid="snapshot_set_id", flag="consistent") | {
        "request": REQUEST, "snapshot_set": SNAPSHOT_SET, "response": RESPONSE, "verdict": STATUS, "warnings": many("text")},
    "radar_address_binding": fields(integer="server_id", date="updated_at") | {"addresses": many("ip")},
    "asset_external_domain": fields(host="name", date="checked_at verified_at", flag="partial") | {
        "dns": {"zone": "host", "records": "dns_records", "errors": many("dns_key")},
        "sources": many(fields(host="hostname", integer="snapshot_id"))},
    "asset_external_domain_ip": fields(host="domain", ip="address"),
    "asset_external_scan_bundle": fields(uid="id", date="created_at", user="created_by") | {"manifest": MANIFEST},
    "asset_external_scan_import": fields(integer="id", uid="bundle_id run_id", digest="digest", date="imported_at",
                                         user="imported_by", filename="filename") | {
        "metadata_json": {"manifest": MANIFEST, "reports": many(REPORTS)}},
    "asset_external_scan_result": fields(integer="id import_id", host="domain", url="target", date="scanned_at") | {
        "data": SITE_RESULT | {"pages": many(SITE_RESULT)}},
    "app_setting": fields(settingkey="key", settingvalue="value_json", date="updated_at", user="updated_by"),
    "asset_zone": fields(zone="name", label="title", text="description", flag="internet_facing confidential") | {"placement": STATUS},
    "network_zone_rule": DATES | fields(integer="id position", flag="enabled", zone="zone", rulevalue="value",
                                        text="note") | {"match": one_of("tag cidr")},
    "network": DATES | fields(integer="id zone_rule_id vlan", network="cidr", label="title site origin_key", zone="zone",
                              user="owner", text="description", date="origin_seen_at") | {
        "zone_source": SOURCE, "origin": SOURCE, "tags": many("label"), "implicit_tags": many("zonetag")},
    "asset": HOST | ASSET_TIMES | fields(integer="id network_id merged_into", host="name_key", flag="network_manual",
                                        text="note") | {"preserved_ips": many("ip"), "tags": many("label"),
        "criticality": STATUS, "criticality_source": SOURCE, "pinned": fields(flag="name fqdn domain ip os criticality network tags")},
    "asset_observation": HOST | fields(integer="id asset_id", sourcekey="source_key", date="seen_at updated_at gone_at") | {
        "source": SOURCE, "extra": EXTRA, "ips": many("ip")},
    "asset_user": ASSET_TIMES | fields(integer="id merged_into", flag="local privileged enabled", sid="sid", text="note",
                                     label="display_name", user="sam upn name_key", host="domain") | {"tags": many("label")},
    "asset_user_observation": fields(integer="id user_id", sourcekey="source_key", date="seen_at gone_at") | {
        "source": SOURCE, "data": EXTRA},
    "asset_user_host": fields(integer="id user_id asset_id", flag="active", date="seen_at gone_at") | {"source": SOURCE, "kind": STATUS},
    "asset_user_group": fields(integer="id user_id", sid="group_sid", label="group_name", flag="direct") | {"source": SOURCE},
    "asset_group": ASSET_TIMES | fields(integer="id members_direct host_asset_id", label="group_key name", sid="sid",
                                       flag="local in_ad", text="description", date="gone_at", host="domain") | {
        "os_family": STATUS, "sources": many(SOURCE)},
    "asset_group_member": fields(integer="id group_id user_id member_group_id asset_id", flag="primary", sid="member_sid",
                                 label="member_name", host="member_domain") | {"source": SOURCE, "member_kind": STATUS},
    "asset_group_gpo": fields(integer="id hosts_total", host="domain", sid="group_sid local_group_sid",
                              label="group_name local_group gpo_name", dn="gpo_dn", flag="filtered", date="seen_at") | {
        "via": STATUS, "action": ACTION, "hosts": many("host")},
    "asset_host_link_group": fields(integer="id revision", label="name", text="note", user="actor", date="updated_at"),
    "asset_host_link_member": fields(integer="group_id asset_id"),
    "asset_host_endpoint": fields(integer="id group_id record_asset_id target_host_id", ip="address target_ip") | {"kind": STATUS},
    "asset_os_lifecycle_identity": fields(integer="asset_id", lifecycleproduct="product", lifecyclekey="key", flag="version_reported"),
    "asset_os_lifecycle_source": fields(label="id", empty="source_url", date="checked_at last_success_at updated_at", text="error"),
    "asset_os_lifecycle_release": fields(lifecycleproduct="product", version="cycle build", label="source_id", empty="source_url",
                                         text="source_note", date="last_seen_at standard_until limited_after extended_until")
                                 | {"extension": STATUS, "state": STATUS, "support_options": {
                                     program: fields(date="until", empty="source_url") for program in RHEL_PROGRAMS}},
    "asset_os_lifecycle_alias": fields(lifecycleproduct="product", version="cycle", lifecyclekey="key"),
    "asset_os_lifecycle_entitlement": fields(integer="asset_id", lifecycleproduct="product", version="cycle", user="verified_by",
                                             flag="confirmed", date="covered_until verified_at") | {"program": RHEL_PROGRAMS},
    "ad_domain": AD_DOMAIN | fields(integer="id", date="created_at"),
    "ad_snapshot": FILE_SNAPSHOT | fields(integer="domain_id objects", emptyjson="summary_json score_json",
                                          unchecked="unchecked_json", null="ca_data_id"),
    "ad_finding": FINDING | fields(user="identity", sid="identity_sid", label="right", adcheck="check",
                                   addetails="details_json"),
    "ksc_server": fields(integer="id", host="name", version="version", date="created_at"),
    "ksc_snapshot": FILE_SNAPSHOT | fields(integer="server_id hosts catalog_inventory_count policy_store_version"),
    "ksc_host": HOST | fields(integer="id snapshot_id rtp_state threats group_id", kschost="host_id", path="group_path",
                              version="agent_version product_version", product="product", emptylistjson="components_json",
                              emptyjson="extra_json", flag="agent_installed agent_alive unassigned",
                              date="last_seen_at bases_at last_fullscan_at") | dict.fromkeys(("protection", "status", "in_ad"), STATUS),
    "ksc_finding": FINDING | fields(host="host host_key"),
    "ksc_policy": fields(integer="id snapshot_id policy_id group_id groups hosts profiles exclusions net_rules settings_total settings_known",
                         label="name", product="product", version="version", path="group_path",
                         flag="active accept_parent has_contents contents_partial described", date="modified_at"),
    "ksc_policy_scope": fields(integer="id snapshot_id policy_id group_id hosts", path="group_path", flag="own"),
    "ksc_software_inventory": fields(integer="id snapshot_id", kschost="host_id", host="host_name", os="os", text="error") | {"status": STATUS},
    "ksc_software_catalog_version": fields(integer="id snapshot_id", productkey="vendor_key product_key", product="publisher",
                                           version="version") | {"search_terms": many("product"), "host_ids": many("integer")},
    "ksc_software": fields(integer="id inventory_id", product="name publisher", productkey="vendor_key product_key", label="product_id",
                           version="version", date="installed_on", empty="install_dir", emptyjson="raw_json") | {"assessment": STATUS},
    "vm_host": fields(integer="id", host="hostname", ip="ip", os="os_name", label="groups", zone="zone", number="value",
                     flag="internet") | {"criticality": STATUS},
    "vm_cve": VM_VECTOR | fields(cve="cve_id", number="cvss epss epss_percentile cvss10 likelihood", integer="exploits_count msf_modules",
                                flag="kev kev_ransomware", date="published kev_added kev_due", text="description") | {
        "cvss_source": STATUS, "av_class": STATUS, "exploitdb_type": STATUS, "msf_rank": STATUS},
    "vm_host_cve": fields(integer="host_id risk", number="risk_raw", cve="cve_id"),
    "vm_finding_state_ref": fields(integer="state_id", vmhost="hostname", ip="ip", cve="cve_id"),
    "vm_ksc_cve": fields(integer="id software_id", cve="cve_id", text="reason", emptyjson="evidence_json",
                         date="checked_at") | {"state": STATUS},
    "platform_finding_state": fields(integer="id scope_id", statekey="key", user="assignee updated_by",
                                    text="reason title", flag="present", date="due_date risk_until first_seen_at resolved_at updated_at") | {
        "module": one_of("ad ksc vm"), "status": STATUS, "severity": STATUS},
    "vm_zone": fields(zone="name", flag="internet_access confidential_data marked"),
    "vm_ref_nvd": VM_VECTOR | fields(cve="cve_id", integer="year", number="cvss_v3 cvss_v2", flag="applicability_loaded",
                                      configurations="configurations_json", text="description", date="published modified"),
    "vm_import": fields(integer="id hosts pairs cves new_zones", date="finished_at", filename="filename") | {"source": SOURCE},
    "vm_package_feed": fields(date="checked_at collected_at", text="error") | {"kind": one_of("unix software")},
    "vm_package_host": fields(vmkey="source_key", host="hostname", ip="ip", os="os_name", date="changed_at") | {
        "kind": one_of("unix software"),
        "packages": many(fields(product="name package vendor publisher source_name", version="version release epoch source_version",
                                label="arch architecture") | {"type": one_of("os generic")})},
    "vm_host_cve_coverage": fields(vmkey="source_key", os="os_name", version="os_version", date="observed_at") | {"ips": many("ip")},
    "vm_host_sbom_scan": fields(integer="asset_id components attempts checked scanned_components", label="target prepared_target",
                                flag="force", null="claim", date="requested_at started_at scan_at", fingerprint="digest",
                                version="db_version scanner_version", text="error") | {
        "status": STATUS, "sources": dict.fromkeys(("ksc", "maxpatrol"), STATUS | {"available"}),
        "findings": many(fields(cve="cve cve_id", advisory="vuln_id", product="name component package profile",
                               version="version installed_version fixed_version upstream_fixed_version",
                               label="purl bom_ref bulletin definition_id", url="bulletin_url") |
                         {"severity": STATUS, "assessment": one_of("candidate vendor_confirmed")}),
        "vendor_summary": fields(integer="confirmed candidates affected unaffected unknown", flag="available has_bulletins",
                                product="profile feed")},
    "vm_sbom_confirmed_cve": fields(integer="asset_id risk", cve="cve_id", number="risk_raw"),
}
