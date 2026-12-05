"""Hosts with both a Radar publication and a confirmed open critical VM finding."""

from collections import defaultdict

from sqlalchemy import select, text

from api.modules.assets.models import Asset
from api.modules.assets.services.software_catalog import _catalog, _host_rows
from api.modules.radar.models import NettraceConfig
from api.modules.radar.nettrace_service import saved_snapshot
from api.modules.radar.path_router import _overview_destinations
from api.modules.radar.publication_hosts import enrich_page
from api.modules.vm.services.query import asset_open_risk_scores
from api.modules.vm.services.settings import load_settings

from .source_types import Source


def exposed_critical(db, data_dir):
    snapshot = saved_snapshot(db, db.get(NettraceConfig, 1))
    if snapshot is None:
        return
    publications = [
        dict(row)
        for row in db.execute(
            text("""
        SELECT d.id AS device_row_id,p AS publication FROM radar_nettrace_device d
        CROSS JOIN LATERAL jsonb_array_elements(d.document->'publications') p
        WHERE d.snapshot_id=:snapshot AND d.document->'publications_meta'->>'status'='ok'
    """),
            {"snapshot": snapshot.id},
        ).mappings()
    ]
    if not publications:
        return
    access = {"assets": "read", "radar": "read", "vm": "read"}
    enrich_page(db, publications, True)
    _overview_destinations(db, access, publications)
    addresses = defaultdict(set)
    for row in publications:
        hosts = row["servers"] if len(row["servers"]) == 1 else []
        hosts = [
            *hosts,
            *(
                d["server"]
                for d in row["nginx_destination_hosts"]
                if not d["ambiguous"] and d["server"]
            ),
        ]
        for host in hosts:
            if host["source"] == "asset":
                addresses[host["id"]].update(
                    str(v)
                    for v in (
                        row["publication"].get("external"),
                        row["publication"].get("internal"),
                    )
                    if v
                )
    if not addresses:
        return
    levels = load_settings(db).weights.levels
    findings = {
        row.asset_id: row.critical
        for row in db.execute(asset_open_risk_scores(set(addresses), levels))
        if row.critical
    }
    if not findings:
        return
    packages = defaultdict(list)
    hosts = _host_rows(_catalog().subquery())
    for aid, product in db.execute(
        select(hosts.c.asset_id, hosts.c.product_key)
        .where(hosts.c.asset_id.in_(findings))
        .distinct()
        .order_by(hosts.c.asset_id, hosts.c.product_key)
    ):
        packages[aid].append(product)
    for asset in db.scalars(
        select(Asset).where(Asset.id.in_(findings), Asset.merged_into.is_(None))
    ):
        yield {
            "key": str(asset.id),
            "title": asset.fqdn or asset.name or asset.ip,
            "aliases": [v for v in (asset.fqdn, asset.name, asset.ip) if v],
            "body": f"Публикация Радара. Открытые критические CVE на хосте: {findings[asset.id]}.",
            "related": " ".join([*sorted(addresses[asset.id]), *packages[asset.id]]),
            "entity_id": f"host:{asset.id}",
            "href": f"/assets/list?asset={asset.id}",
            "observed_at": snapshot.collected_at,
        }


SOURCE = Source(
    "exposed-critical",
    "assets",
    "Хосты с внешней публикацией и критическими CVE",
    (
        "asset",
        "asset_observation",
        "asset_host_endpoint",
        "asset_host_link_member",
        "radar_nettrace_config",
        "radar_nettrace_snapshot",
        "radar_nettrace_device",
        "radar_server",
        "radar_snapshot",
        "radar_address_binding",
        "ksc_snapshot",
        "ksc_host",
        "ksc_software_catalog_version",
        "vm_host",
        "vm_host_cve",
        "vm_package_host",
        "vm_cve",
        "vm_finding_state_ref",
        "vm_host_cve_coverage",
        "vm_sbom_confirmed_cve",
        "vm_host_sbom_scan",
        "platform_finding_state",
        "app_setting",
    ),
    requires=("radar", "vm"),
    loader=exposed_critical,
)
