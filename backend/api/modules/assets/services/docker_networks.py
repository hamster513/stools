"""Host-local Docker network classification from inventory evidence and owner-defined ranges."""
import ipaddress

from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.orm import Session

from api.modules.assets.models import Asset, AssetObservation
from api.modules.ksc.models import KscSnapshot
from api.modules.ksc.software_models import KscSoftware, KscSoftwareInventory
from api.modules.vm.services.software import latest_snapshot_ids

ENGINE_NAMES = (
    "docker", "docker-ce", "docker-ee", "docker-engine", "docker.io", "moby-engine",
    "docker engine", "docker desktop", "docker for windows", "docker for mac",
    "docker engine - community", "docker engine - enterprise",
)
FIRST = ipaddress.IPv4Address("172.17.0.0")
LAST = ipaddress.IPv4Address("172.31.255.255")


def docker_evidence(db: Session, rows: list[AssetObservation]) -> dict[int, str]:
    """Batch the same evidence checks for one host or the network registry."""
    rows = [r for r in rows if r.gone_at is None]
    found: dict[int, str] = {}
    vm = {r.source_key: r.asset_id for r in rows if r.source == "vm"}
    if vm:
        keys = db.scalars(text("""
            SELECT DISTINCT p.source_key FROM vm_package_host p
            CROSS JOIN LATERAL jsonb_array_elements(p.packages) AS x(item)
            WHERE p.source_key = ANY(:keys)
              AND lower(btrim(x.item->>'name')) = ANY(:names) LIMIT :limit
        """), {"keys": list(vm), "names": list(ENGINE_NAMES), "limit": len(vm)})
        found.update((vm[key], "vm_software") for key in keys)

    ksc = {}
    for row in rows:
        if row.source == "ksc" and row.asset_id not in found:
            server, sep, host = row.source_key.partition(":")
            if sep and server.isascii() and server.isdecimal():
                ksc[(int(server), host)] = row.asset_id
    if ksc:
        matches = db.execute(select(KscSnapshot.server_id, KscSoftwareInventory.host_id)
            .select_from(KscSoftware).join(KscSoftwareInventory).join(KscSnapshot).where(
                KscSnapshot.id.in_(latest_snapshot_ids()),
                or_(*(and_(KscSnapshot.server_id == server, KscSoftwareInventory.host_id == host) for server, host in ksc)),
                KscSoftwareInventory.status == "complete", func.lower(func.btrim(KscSoftware.name)).in_(ENGINE_NAMES),
            ).distinct().limit(len(ksc)))
        found.update((ksc[(server, host)], "ksc_software") for server, host in matches)

    vm = {key: asset_id for key, asset_id in vm.items() if asset_id not in found}
    if vm:
        keys = db.scalars(text("""
            SELECT DISTINCT (h.host->>'hostname') || '|' || coalesce(h.host->>'ip', '') AS source_key
            FROM vm_docker_image d CROSS JOIN LATERAL json_array_elements(d.details->'hosts') AS h(host)
            WHERE (h.host->>'hostname') || '|' || coalesce(h.host->>'ip', '') = ANY(:keys)
              AND EXISTS (SELECT 1 FROM vm_docker_snapshot WHERE id = 1 AND collected_at IS NOT NULL)
            LIMIT :limit
        """), {"keys": list(vm), "limit": len(vm)})
        found.update((vm[key], "vm_docker") for key in keys)
    return found


def candidate_networks(asset: Asset, rows: list[AssetObservation]) -> dict[str, set[str]]:
    live = [r for r in rows if r.gone_at is None]
    values = [asset.ip, *(asset.preserved_ips or []), *(ip for r in live for ip in [r.ip, *(r.ips or [])])]
    networks: dict[str, set[str]] = {}
    for value in values:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if address.version == 4 and FIRST <= address <= LAST:
            cidr = str(ipaddress.ip_network(f"{address}/16", strict=False))
            networks.setdefault(cidr, set()).add(str(address))
    return networks


def docker_networks(db: Session, asset: Asset, rows: list[AssetObservation]) -> list[dict]:
    networks = candidate_networks(asset, rows)
    if not networks or not (source := docker_evidence(db, rows).get(asset.id)):
        return []
    return [{"cidr": cidr, "ips": sorted(ips, key=ipaddress.ip_address), "source": source}
            for cidr, ips in sorted(networks.items())]
