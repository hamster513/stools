"""One PostgreSQL read view, bounded batches, no scan or state updates."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sqlite3
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from api.modules.assets.models import Asset, AssetObservation
from api.modules.radar.models import NettraceConfig
from api.modules.radar.nettrace_service import saved_snapshot
from api.modules.vm.core.priority import priority_policy
from api.modules.vm.models import VmCve, VmImport, VmJob, VmRefState, VmZone
from api.modules.vm.risk_models import RiskHost, RiskHostCve
from api.modules.vm.sbom_models import HostSbomScan, VmHostCoverage, VmSbomConfirmedCve
from api.modules.vm.services import host_sbom, trivy_scan
from api.modules.vm.services.jobs import DATA_KINDS, IMPORT_KINDS
from api.modules.vm.services.query import ST
from api.modules.vm.services.settings import load_settings
from api.modules.vm.sync_models import VmRefSyncState
from api.routers.irp_assets import addresses_for_assets, canonical_asset_links, resolve_assets
from api.routers.irp_exposure import (
    PublicationLookup,
    UnusableSnapshot,
    _publication_rows,
    exposure,
)

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,20}")
PACKAGE_FIELDS = (
    "package",
    "installed_version",
    "fixed_version",
    "purl",
    "severity",
    "assessment",
    "profile",
    "bulletin",
    "bulletin_url",
    "upstream_fixed_version",
)
CVE_FIELDS = (
    "cvss",
    "cvss_source",
    "v3_av",
    "v3_pr",
    "v3_ui",
    "v2_av",
    "v2_ac",
    "v2_au",
    "epss",
    "epss_percentile",
    "kev",
    "kev_added",
    "kev_due",
    "kev_ransomware",
    "exploits_count",
    "msf_modules",
    "msf_rank",
    "exploitdb_type",
    "description",
    "published",
)


def _iso(value: date) -> str:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
    return value.isoformat()


def pack(data: Any) -> str:
    return json.dumps(data, default=_iso, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def digest(data: Any) -> str:
    return hashlib.sha256(pack(data).encode()).hexdigest()


def _finished_import(db: Session) -> VmImport | None:
    jobs = select(VmJob.id, VmJob.kind, VmJob.status).where(VmJob.kind.in_((*DATA_KINDS, "bulk_status")))
    if db.execute(jobs.where(VmJob.status == "running").limit(1)).first():
        raise ValueError("VM data is changing")
    if db.scalar(select(VmRefSyncState.name).where(VmRefSyncState.pending_rebuild.is_(True)).limit(1)):
        raise ValueError("VM reference rebuild pending")
    latest = db.execute(jobs.where(VmJob.kind.in_(IMPORT_KINDS)).order_by(VmJob.id.desc()).limit(1)).first()
    if latest and latest.status != "done":
        raise ValueError("Incomplete VM import")
    recalc = db.execute(jobs.where(VmJob.kind == "recalculate").order_by(VmJob.id.desc()).limit(1)).first()
    if recalc and recalc.status != "done" and (not latest or latest.id < recalc.id):
        raise ValueError("Incomplete risk recalculation")
    return db.scalar(select(VmImport).order_by(VmImport.id.desc()).limit(1))


def _links(db: Session) -> dict[str, int | None]:
    live = (AssetObservation.source == "vm", AssetObservation.gone_at.is_(None))
    links = canonical_asset_links(select(AssetObservation.asset_id).where(*live))
    rows = db.execute(
        select(AssetObservation.source_key, links.c.asset_id)
        .outerjoin(links, links.c.origin_id == AssetObservation.asset_id)
        .where(*live)
    )
    return {key: aid for key, aid in rows}


def _publication_index(db: Session, cache: sqlite3.Connection) -> PublicationLookup | None:
    """Parse the saved roster once. The temporary index is never in the published file."""
    snapshot = saved_snapshot(db, db.get(NettraceConfig, 1))
    if snapshot is None or not isinstance(snapshot.snapshot_set, dict):
        return None
    cache.executescript("""
        CREATE TEMP TABLE pubs(seq INTEGER PRIMARY KEY, outside TEXT, inside TEXT, name TEXT, data TEXT);
        CREATE INDEX temp.pub_out ON pubs(outside);
        CREATE INDEX temp.pub_in ON pubs(inside);
        CREATE INDEX temp.pub_name ON pubs(name);
    """)
    try:
        for row in _publication_rows(db, snapshot, set(), set(), None, all_publications=True):
            name = row["name"]
            cache.execute(
                "INSERT INTO pubs(outside,inside,name,data) VALUES(?,?,?,?)",
                (
                    row["external"],
                    row["internal"],
                    name.strip(" ").rstrip(".").lower() if name else None,
                    pack(row),
                ),
            )
    except UnusableSnapshot:
        return None

    def lookup(outside: set[str], inside: set[str], name: str | None) -> Iterator[dict[str, Any]]:
        rows = cache.execute(
            """
            SELECT data FROM pubs WHERE outside IN (SELECT value FROM json_each(?))
                OR inside IN (SELECT value FROM json_each(?)) OR name=? ORDER BY seq
        """,
            (pack(sorted(outside)), pack(sorted(inside)), name),
        )
        for (data,) in rows:
            yield json.loads(data)

    return lookup


def _assets(
    db: Session,
    cache: sqlite3.Connection,
    ids: set[int],
    salt: bytes,
    exposure_allowed: bool,
    stopping: Callable[[], bool],
) -> None:
    lookup = _publication_index(db, cache) if exposure_allowed else None
    ordered = sorted(ids)
    for start in range(0, len(ordered), 500):
        assets = list(
            db.scalars(select(Asset).where(Asset.id.in_(ordered[start : start + 500]), Asset.merged_into.is_(None)))
        )
        addresses = addresses_for_assets(db, assets)
        for asset in assets:
            if stopping():
                raise InterruptedError
            row = {
                "asset_id": str(asset.id),
                "mapping": "matched",
                "name": asset.name,
                "fqdn": asset.fqdn or None,
                "addresses": sorted(addresses[asset.id]),
                "os": asset.os or None,
                "published": None,
            }
            if lookup and (asset.fqdn or asset.ip):
                status, data, _ = exposure(db, "domain" if asset.fqdn else "ip", asset.fqdn or asset.ip, lookup=lookup)
                if status == "ok" and not data["truncated"] and [h["id"] for h in data["hosts"]] == [str(asset.id)]:
                    row.update(published=data["published"], publications=data["publications"])
            identity = f"asset/{asset.id}/{_iso(asset.created_at)}"
            prefix = hmac.digest(salt, identity.encode(), "sha256").hex()
            cache.execute("INSERT INTO assets VALUES(?,?,?)", (asset.id, prefix, pack(row)))


def _orphan(db: Session, cache: sqlite3.Connection, host: RiskHost, key: str, broken: bool, salt: bytes) -> int:
    # Names and addresses can signal ambiguity, but never establish a durable binding.
    matches = {
        a.id
        for kind, value in (("host", host.hostname), ("ip", host.ip))
        if value
        for a in resolve_assets(db, kind, value, limit=2)
    }
    mapping = "ambiguous" if broken or len(matches) > 1 else "unmatched"
    row = {
        "asset_id": None,
        "mapping": mapping,
        "name": host.hostname,
        "fqdn": None,
        "os": None,
        "addresses": [host.ip] if host.ip else [],
        "published": None,
    }
    prefix = hmac.digest(salt, ("vm/" + key).encode(), "sha256").hex()
    cache.execute("INSERT INTO assets VALUES(?,?,?)", (-host.id, prefix, pack(row)))
    return -host.id


def _coverage(
    cache: sqlite3.Connection,
    aid: int,
    source: str,
    observed: datetime,
    reason: str,
    checked: bool | None = None,
    scan_status: str | None = None,
) -> None:
    # Neither a VM import nor an exhaustive inventory check proves full host coverage.
    row = {
        "asset_id": str(aid),
        "source": source,
        "complete": False,
        "reason": reason,
        "observed_at": observed,
        "time_source": "import" if source == "vm" else "sbom_scan",
        "inventory_checked": checked,
        "scan_status": scan_status,
        "scan_at": observed if source == "sbom" else None,
        "scan_id": None,
    }
    cache.execute("INSERT INTO coverage(data) VALUES(?)", (pack(row),))


def _scans(
    db: Session, cache: sqlite3.Connection, root: Path, as_of: datetime, states: dict[str, Any]
) -> dict[int, dict[str, Any]]:
    times: dict[int, dict[str, Any]] = {}
    revision = trivy_scan.with_bulletin_revision(trivy_scan.database_revision(root), root)
    targets = {r.id: r.target for r in db.execute(text(host_sbom._CLOCK), {"only": 0, "rev": revision})}
    scans = (
        select(HostSbomScan)
        .join(Asset)
        .where(Asset.merged_into.is_(None))
        .order_by(HostSbomScan.asset_id)
        .execution_options(yield_per=8)
    )
    for scan in db.scalars(scans):
        aid = scan.asset_id
        states["statuses"][scan.status] = states["statuses"].get(scan.status, 0) + 1
        if not scan.scan_at or scan.scan_at > as_of:
            states["missing_time"] += 1
            continue
        current = scan.target == scan.prepared_target == targets.get(aid)
        sources = set((scan.sources or {}).values())
        checked = bool(
            current
            and scan.status == "ready"
            and sources == {"available"}
            and scan.components
            and scan.checked == scan.scanned_components == scan.components
        )
        reason = "inventory_only" if checked else "inventory_incomplete" if current else "inventory_stale"
        _coverage(cache, aid, "sbom", scan.scan_at, reason, checked, scan.status)
        times[aid] = {
            "observed_at": scan.scan_at,
            "scan_status": scan.status,
            "inventory_checked": checked,
            "coverage_reason": reason,
            "inventory_current": current,
        }
        packages: dict[str, dict[str, Any]] = {}
        for finding in scan.findings or ():
            bulletin = finding.get("bulletin")
            if (
                finding.get("assessment") != "vendor_confirmed"
                or not isinstance(bulletin, str)
                or not bulletin.strip()
                or not finding.get("package")
            ):
                continue
            cve = str(finding.get("vuln_id")).strip().upper()
            item = {k: finding[k] for k in PACKAGE_FIELDS if k in finding}
            packages.setdefault(cve, {})[pack(item)] = item
        for cve, entries in packages.items():
            cache.execute(
                "INSERT INTO extras VALUES(?,?,?,?)",
                (aid, cve, "packages", pack([entries[k] for k in sorted(entries)])),
            )
    states["observed_assets"] = len(times)
    return times


def _hosts(
    db: Session,
    cache: sqlite3.Connection,
    salt: bytes,
    as_of: datetime,
    journal: VmImport | None,
    links: dict[str, int | None],
    times: dict[int, dict[str, Any]],
    states: dict[str, Any],
) -> dict[int, int]:
    coverage = {c.source_key: c for c in db.scalars(select(VmHostCoverage))}
    observed: dict[int, datetime] = {}
    for key, entry in coverage.items():
        aid = links.get(key)
        if aid and entry.observed_at <= as_of:
            observed[aid] = max(observed.get(aid, entry.observed_at), entry.observed_at)
        else:
            states["unlinked_or_undated"] += 1
    for aid, seen in sorted(observed.items()):
        _coverage(cache, aid, "vm", seen, "scan_time_and_extent_unknown")
    states["observed_assets"] = len(observed)
    zones = {z.name: z for z in db.scalars(select(VmZone).where(VmZone.marked))}
    groups: dict[int, int] = {}
    origins: dict[tuple[str, str], list[tuple[int, int]]] = {}
    sbom = dict(db.execute(text("SELECT asset_id,id FROM vm_sbom_risk_host")).tuples().all())
    by_host = {h: aid for aid, h in sbom.items()}
    for host in db.scalars(select(RiskHost)):
        key = host.state_hostname + "|" + host.ip
        c = coverage.get(key)
        zone = zones.get(host.zone) if host.zone else None
        label = host.hostname or host.ip
        if not label or "\n" in label or "\r" in label:
            raise ValueError("Invalid host label")
        context = {
            "host": label,
            "ip": host.ip or None,
            "os": host.os_name or None,
            "os_version": c.os_version if c and c.os_version else None,
            "criticality": host.criticality or None,
            "zone": host.zone or None,
            "zone_marked": bool(zone),
            "internet_access": zone.internet_access if zone else None,
            "confidential_data": zone.confidential_data if zone else None,
            "state_key": key,
        }
        if host.id > 0:
            aid = links.get(key) or _orphan(db, cache, host, key, key in links, salt)
            when = c.observed_at if c else journal.finished_at if journal else None
            if not when or when > as_of:
                raise ValueError("VM observation unavailable")
            groups[host.id] = aid
            origins.setdefault((host.state_hostname, host.ip), []).append((aid, host.id))
            row = dict(context, source="vm", source_key=key, observed_at=when, time_source="import")
            cache.execute("INSERT INTO hosts VALUES(?,?)", (host.id, pack(row)))
        if host.id in by_host:
            aid = by_host[host.id]
            if aid not in times:
                raise ValueError("SBOM observation unavailable")
            origins.setdefault((host.state_hostname, host.ip), []).append((aid, -aid))
            row = dict(context, source="sbom", source_key=f"asset:{aid}", time_source="sbom_scan", **times[aid])
            cache.execute("INSERT INTO hosts VALUES(?,?)", (-aid, pack(row)))
    for st in db.execute(
        select(
            ST.c.hostname, ST.c.ip, ST.c.cve_id, ST.c.status, ST.c.due_date, ST.c.risk_until, ST.c.first_seen_at
        ).execution_options(yield_per=2000)
    ):
        for aid, h in origins.get((st.hostname, st.ip), ()):
            state = {
                "status": st.status,
                "risk_until": st.risk_until,
                "first_seen_at": st.first_seen_at,
                "due_date": st.due_date,
            }
            cache.execute("INSERT INTO extras VALUES(?,?,?,?)", (aid, st.cve_id.upper(), str(h), pack(state)))
    return groups


def _catalog(db: Session, cache: sqlite3.Connection, policy: dict[str, Any], needed: set[str]) -> None:
    # VmCve is also populated by image scans. Only host evidence belongs to this snapshot.
    for cve in db.scalars(select(VmCve).execution_options(yield_per=500)):
        if cve.cve_id.upper() not in needed:
            continue
        if (cve.cvss is not None and not 0 <= cve.cvss <= 10) or (cve.epss is not None and not 0 <= cve.epss <= 1):
            raise ValueError("Invalid CVE score")
        data = {field: getattr(cve, field) for field in CVE_FIELDS}
        if "kev" not in policy["references"] and not cve.kev:
            data.update(kev=None, kev_added=None, kev_due=None, kev_ransomware=None)
        summary = {"cvss": cve.cvss, "epss": cve.epss, "kev": data["kev"], "fingerprint": digest(data)}
        cache.execute("INSERT INTO cves VALUES(?,?,?)", (cve.cve_id.upper(), pack(summary), pack(data)))
    if cache.execute("SELECT count(*) FROM cves").fetchone()[0] != len(needed):
        raise ValueError("Incomplete CVE catalog")


def populate(
    db: Session,
    cache: sqlite3.Connection,
    root: Path,
    salt: bytes,
    as_of: datetime,
    exposure_allowed: bool,
    stopping: Callable[[], bool],
) -> tuple[dict[str, Any], dict[str, Any]]:
    journal = _finished_import(db)
    if journal and journal.finished_at > as_of:
        raise ValueError("Invalid import timestamp")
    policy = {
        "model": priority_policy(),
        "threshold": load_settings(db).threshold,
        "references": {r.name: _iso(r.loaded_at) for r in db.scalars(select(VmRefState))},
    }
    states: dict[str, dict[str, Any]] = {
        "vm": {
            "complete": False,
            "import_source": journal.source if journal else None,
            "imported_at": _iso(journal.finished_at) if journal else None,
            "reason": "scan_time_and_extent_unknown",
            "unlinked_or_undated": 0,
        },
        "sbom": {"complete": False, "reason": "inventory_only", "missing_time": 0, "statuses": {}},
    }
    links = _links(db)
    times = _scans(db, cache, root, as_of, states["sbom"])
    if not journal and not times:
        raise ValueError("No completed source")
    _assets(db, cache, set(times) | {a for a in links.values() if a}, salt, exposure_allowed, stopping)
    groups = _hosts(db, cache, salt, as_of, journal, links, times, states["vm"])
    # Keep suppressed confirmations as evidence only. They must not override the score of the risk view.
    for aid, cve, risk, raw in db.execute(
        select(
            VmSbomConfirmedCve.asset_id,
            VmSbomConfirmedCve.cve_id,
            VmSbomConfirmedCve.risk,
            VmSbomConfirmedCve.risk_raw,
        ).execution_options(yield_per=2000)
    ):
        if aid in times:
            cache.execute("INSERT INTO extras VALUES(?,?,?,?)", (aid, cve.upper(), "sbom", pack([risk, raw])))

    vm_count = 0
    needed: set[str] = set()

    def rows() -> Iterator[tuple[int, str, str]]:
        nonlocal vm_count
        pair = RiskHostCve
        stmt = select(pair.host_id, pair.cve_id, pair.risk, pair.risk_raw, pair.sbom_asset_id)
        for h, cve, risk, raw, sbom_id in db.execute(stmt.execution_options(yield_per=5000)):
            if stopping():
                raise InterruptedError
            cve = cve.upper()
            if not CVE.fullmatch(cve) or not 0 <= risk <= 100 or not math.isfinite(raw):
                raise ValueError("Invalid VM pair")
            if sbom_id is None:
                vm_count += 1
                aid = groups[h]
            else:
                aid, h = sbom_id, -sbom_id
            needed.add(cve)
            yield aid, cve, f"[[{h},{risk},{raw}]]"

    cache.executemany(
        """
        INSERT INTO pairs VALUES(?,?,?) ON CONFLICT(a,c) DO UPDATE SET
          evidence=json_insert(evidence,'$[#]',json_extract(excluded.evidence,'$[0]'))
    """,
        rows(),
    )
    if vm_count != (journal.pairs if journal else 0):
        raise ValueError("Incomplete VM snapshot")
    _catalog(db, cache, policy, needed)
    return states, policy
