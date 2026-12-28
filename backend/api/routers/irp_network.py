"""Only saved NetTrace evidence. No evaluation, device access or network requests."""
from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address, ip_address, ip_network
from typing import Any, Literal

from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    NettraceEvaluation,
    NettraceSnapshot,
    PublicationAccess,
)
from api.modules.radar.nettrace_client import NettraceError, snapshot_set
from api.modules.radar.nettrace_service import assess, request_hash, saved_snapshot
from api.modules.radar.paths import port_ranges, public_source
from api.routers.irp_context import ContextMissing, Firewall, Flow, Path

MAX_PUBLICATIONS = 256
PolicyDecision = Literal["allow", "deny", "unknown"]


def snapshot(db: Session) -> NettraceSnapshot | None:
    config = db.get(NettraceConfig, 1)
    if not config or not config.enabled:
        return None
    snap = saved_snapshot(db, config)
    if snap is None:
        return None
    metadata = snapshot_set(snap.snapshot_set)
    if (metadata["id"] != snap.snapshot_set_id or not metadata["devices"]
            or len(metadata["devices"]) != snap.device_count):
        return None
    return snap


def _stamp(value: str | None, snap: NettraceSnapshot) -> datetime:
    # Older snapshots lack upstream timestamps. Use the stored collection time, never now.
    return datetime.fromisoformat(value) if value else snap.collected_at


def policies(snapshot_id: int) -> Select[tuple[PublicationAccess]]:
    return select(PublicationAccess).join(
        NettraceDevice, NettraceDevice.id == PublicationAccess.device_row_id,
    ).where(NettraceDevice.snapshot_id == snapshot_id)


def has_policy(db: Session, snapshot_id: int) -> bool:
    # A failed firewall export also creates PublicationAccess rows, all with unknown status.
    usable = policies(snapshot_id).where(NettraceDevice.document["firewall"]["status"].as_string() == "ok")
    return bool(db.scalar(select(usable.exists())))


def network_path(db: Session, query: Flow) -> Path | ContextMissing:
    snap = snapshot(db)
    if snap is None:
        return ContextMissing(query=query, status="not_configured")
    stamp = _stamp(snap.snapshot_set.get("oldest_collected_at"), snap)
    unknown = Path(query=query, as_of=stamp, decision="unknown")
    if any(ip_address(ip).version != 4 for ip in (query.source_ip, query.target_ip)):
        return unknown
    # A calculation for a forced entry interface is not a general route for this pair.
    body = {"source": {"address": query.source_ip},
            "destination": {"address": query.target_ip, "port": query.target_port}, "protocol": query.protocol}
    e = NettraceEvaluation
    saved = db.scalar(select(e).where(
        e.generation == snap.generation, e.snapshot_set_id == snap.snapshot_set_id,
        e.request_hash == request_hash(body), e.finished_at.is_not(None),
    ).order_by(e.finished_at.desc(), e.id.desc()).limit(1))
    if not saved or not saved.consistent or saved.request != body or not saved.response:
        return unknown
    response = saved.response
    try:
        verdict, consistent, _ = assess(saved.snapshot_set, snap.snapshot_set, response, body)
    except (NettraceError, KeyError, TypeError):
        return unknown
    if (not consistent or saved.verdict != verdict or verdict not in ("allowed", "blocked")
            or response.get("missing_data")):
        return unknown
    return Path(query=query, as_of=stamp,
                decision="reachable" if saved.verdict == "allowed" else "blocked")


def _port(value: object, port: int) -> bool:
    return any(lo <= port <= hi for lo, hi in (port_ranges(value) or []))


def _decision(segment: dict[str, Any], source: IPv4Address) -> PolicyDecision:
    # An external publication models only the public IPv4 source space.
    if segment.get("status") == "blocked":
        return "deny"
    if segment.get("status") not in {"all", "subset"}:
        return "unknown"
    include, exclude = segment.get("sources"), segment.get("exclusions")
    if not isinstance(include, list) or not include or not isinstance(exclude, list) or len(include) + len(exclude) > 512:
        return "unknown"
    networks = [ip_network(item) for item in include + exclude if isinstance(item, str)]
    if len(networks) != len(include) + len(exclude) or any(net.version != 4 for net in networks):
        return "unknown"
    allowed = any(source in net for net in networks[:len(include)])
    denied = any(source in net for net in networks[len(include):])
    return "allow" if allowed and not denied else "deny"


def firewall_access(db: Session, query: Flow) -> Firewall | ContextMissing:
    snap = snapshot(db)
    if snap is None or not has_policy(db, snap.id):
        return ContextMissing(query=query, status="not_configured")
    stamp = _stamp(snap.snapshot_set.get("oldest_collected_at"), snap)
    unknown = Firewall(query=query, as_of=stamp, decision="unknown")
    if not public_source(query.source_ip) or ip_address(query.target_ip).version != 4:
        return unknown
    # Use the saved segment for this exact external address, protocol and destination port.
    # No topology inference and no export of rules, NAT targets or source lists.
    publication = NettraceDevice.document["publications"][PublicationAccess.publication_index]
    candidates = policies(snap.id).add_columns(
        publication, NettraceDevice.document["firewall"]["status"].as_string(),
    ).where(
        publication["external"].as_string() == query.target_ip,
        publication["protocol"].as_string().in_(("any", query.protocol)),
    ).limit(MAX_PUBLICATIONS + 1)
    match: PolicyDecision | None = None
    for i, (policy, pub, status) in enumerate(db.execute(candidates)):
        if i >= MAX_PUBLICATIONS or status != "ok" or not port_ranges(pub.get("ports")):
            return unknown
        if not _port(pub["ports"], query.target_port):
            continue
        if match is not None:
            return ContextMissing(query=query, status="ambiguous")
        if policy.status == "unknown" and not policy.data.get("segments"):
            return unknown
        segments = [s for s in policy.data["segments"] if s.get("protocol") == query.protocol
                    and _port(s.get("ports"), query.target_port)]
        if len(segments) != 1:
            return unknown
        if policy.data.get("collected_at"):
            stamp = _stamp(policy.data["collected_at"], snap)
        match = _decision(segments[0], IPv4Address(query.source_ip))
    if match is None:
        return ContextMissing(query=query, status="not_found")
    return Firewall(query=query, as_of=stamp, decision=match)
