"""The fixed, versioned vocabulary of the diagnostic topology report."""

# Relational and soft links, including keys that can legitimately be unresolved.
ROW_EDGES = {
    "radar_server": "id hostname latest_snapshot_id",
    "radar_snapshot": "id server_id",
    "radar_address_binding": "server_id addresses",
    "radar_nettrace_config": "id generation latest_snapshot_id",
    "radar_nettrace_snapshot": "id generation snapshot_set_id snapshot_set",
    "radar_nettrace_device": "id snapshot_id device_id",
    "radar_firewall_entry": "device_row_id kind ordinal ref data",
    "radar_publication_access": "device_row_id publication_index status data",
    "radar_nettrace_evaluation": "id generation cache_source_id snapshot_set_id request request_hash verdict consistent",
    "asset_external_domain": "name dns sources",
    "asset_external_domain_ip": "domain address",
    "asset_external_scan_import": "id bundle_id run_id",
    "asset_external_scan_bundle": "id manifest",
    "asset_external_scan_result": "id import_id domain target data",
    "asset": "id merged_into network_id name fqdn ip preserved_ips",
    "asset_observation": "id asset_id source source_key ip ips",
    "asset_host_link_member": "group_id asset_id",
    "asset_host_endpoint": "id group_id kind address record_asset_id target_ip target_host_id",
    "asset_user": "id sid domain merged_into",
    "asset_user_host": "user_id asset_id source kind active gone_at",
    "asset_user_observation": "user_id source source_key",
    "asset_user_group": "user_id group_sid direct",
    "asset_group": "id domain sid host_asset_id",
    "asset_group_member": "group_id member_group_id user_id asset_id member_kind primary",
    "asset_group_gpo": "id domain group_sid gpo_dn action hosts",
    "ksc_host": "id snapshot_id host_id group_id",
    "ksc_policy_scope": "snapshot_id policy_id group_id own",
    "ksc_software_inventory": "id snapshot_id host_id",
    "ksc_software": "id inventory_id name version",
    "ksc_software_catalog_version": "snapshot_id vendor_key product_key version host_ids",
    "ad_finding": "snapshot_id key identity_sid check severity",
    "vm_finding_state_ref": "state_id hostname ip cve_id",
    "platform_finding_state": "id module scope_id key status present",
    "vm_host_cve": "host_id cve_id risk",
    "vm_sbom_confirmed_cve": "asset_id cve_id risk",
    "vm_ksc_cve": "software_id cve_id state",
    "asset_os_lifecycle_identity": "asset_id product key",
    "asset_os_lifecycle_entitlement": "asset_id product cycle confirmed covered_until",
}


NETTRACE_COLLECTIONS = ("rules", "interfaces", "publications")
REQUIRED_KINDS = frozenset(ROW_EDGES) | {
    "app_setting", "nginx.site", "nginx.route", "nginx.hop", "publication.service",
    "publication.destination", "publication.unresolved", "domain.path", "domain.unresolved",
    "asset.vm", "asset.risk", "asset.ksc_policy", "user.risk", "ad.subject", "ad.effective_policy",
    "ad.native_membership", "ksc.native_group", "ksc.native_host", "ksc.native_policy",
    *("nettrace." + field for field in NETTRACE_COLLECTIONS),
}
ALLOWED_KINDS = REQUIRED_KINDS
