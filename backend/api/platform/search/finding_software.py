"""Confirmed software evidence for the host–CVE pairs visible in a dossier."""
from collections import defaultdict

from sqlalchemy import String, and_, case, cast, column, func, literal_column, select, true, tuple_
from sqlalchemy.dialects.postgresql import JSONB

from api.modules.assets.models import AssetObservation
from api.modules.ksc.models import KscSnapshot
from api.modules.ksc.software_models import KscSoftware, KscSoftwareInventory
from api.modules.vm.risk_models import asset_risk_host_ids
from api.modules.vm.sbom_models import HostSbomScan, VmSbomConfirmedCve
from api.modules.vm.services.software import latest_snapshot_ids
from api.modules.vm.software_models import VmKscCve

from .models import FindingSoftware


def _sbom_products(db, pairs):
    scan = HostSbomScan
    confirmed = VmSbomConfirmedCve
    array = case((func.jsonb_typeof(scan.findings) == "array", scan.findings),
                 else_=literal_column("'[]'::jsonb"))
    finding = func.jsonb_array_elements(array).table_valued(column("value", JSONB))
    value = finding.c.value
    cve = func.upper(func.trim(value["vuln_id"].astext))
    name = func.trim(value["package"].astext)
    return db.execute(select(scan.asset_id, cve, name).select_from(scan)
        .join(finding, true())
        .join(confirmed, and_(confirmed.asset_id == scan.asset_id, confirmed.cve_id == cve))
        .where(tuple_(confirmed.asset_id, confirmed.cve_id).in_(pairs),
               value["assessment"].astext == "vendor_confirmed",
               func.trim(value["bulletin"].astext) != "", name != "").distinct())


def _ksc_products(db, pairs):
    inv = KscSoftwareInventory
    obs = AssetObservation
    name = func.trim(KscSoftware.name)
    return db.execute(select(obs.asset_id, VmKscCve.cve_id, name).select_from(VmKscCve)
        .join(KscSoftware, KscSoftware.id == VmKscCve.software_id)
        .join(inv, inv.id == KscSoftware.inventory_id)
        .join(KscSnapshot, KscSnapshot.id == inv.snapshot_id)
        .join(obs, obs.source_key == cast(KscSnapshot.server_id, String) + ":" + inv.host_id)
        .where(obs.source == "ksc", obs.gone_at.is_(None), inv.snapshot_id.in_(latest_snapshot_ids()),
               tuple_(obs.asset_id, VmKscCve.cve_id).in_(pairs),
               VmKscCve.state == "affected", name != "").distinct())


def finding_software(db, host_ids, findings, *, ksc_read):
    if not findings:
        return {}
    links = asset_risk_host_ids(host_ids, with_asset=True).subquery()
    assets = defaultdict(set)
    for host_id, asset_id in db.execute(select(links.c.id, links.c.asset_id)
            .where(links.c.id.in_({row.host_id for row in findings}))):
        assets[host_id].add(asset_id)
    result = {}
    by_asset = defaultdict(list)
    for row in findings:
        candidates = assets[row.host_id]
        asset = row.sbom_asset_id if row.sbom_asset_id in candidates else None
        if asset is None and len(candidates) == 1:
            asset = next(iter(candidates))
        item = FindingSoftware(host_key=f"host:{asset}" if asset is not None else f"vm:{row.host_id}")
        result[f"{row.host_id}:{row.cve_id}"] = item
        if asset is not None:
            by_asset[asset, row.cve_id].append(item)
    if by_asset:
        pairs = list(by_asset)
        sources = [("SBOM", _sbom_products)]
        if ksc_read:
            sources.append(("KSC", _ksc_products))
        for source, query in sources:
            for asset_id, cve, name in query(db, pairs):
                for item in by_asset[asset_id, cve]:
                    item.products.setdefault(name, []).append(source)
    return result
