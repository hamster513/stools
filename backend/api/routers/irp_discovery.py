"""Read the effective capabilities without launching collectors or probing remote services."""
from typing import cast

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from api.db.models import AppSetting
from api.irp_config import SCOPES, Scope
from api.modules.ad.models import AdConnection
from api.modules.assets.topology_models import HostEndpoint
from api.modules.ksc.models import KscConnection, KscSnapshot
from api.modules.radar.models import NettraceConfig
from api.modules.radar.nettrace_service import connection_ready, saved_snapshot
from api.modules.siem.monitoring.service import KEY as SIEM_KEY
from api.modules.vm.services.irp_feed_store import open_snapshot
from api.routers.irp_context import Capabilities, State
from api.routers.irp_enrichment import ADAPTERS, Source
from api.routers.irp_network import has_policy, snapshot
from api.routers.irp_siem_coverage import reports
from api.routers.irp_software import _inventory_ready
from api.settings import Settings


def _state(db: Session, settings: Settings, scope: Scope) -> State:
    if scope == "vm_findings":
        with open_snapshot(settings, ""):
            return "ready"
    if scope == "siem_coverage":
        if db.scalar(select(reports().exists())):
            return "ready"
        return "unavailable" if db.get(AppSetting, SIEM_KEY) else "disabled"
    if scope in ("network_path", "firewall_access", "exposure"):
        config = db.get(NettraceConfig, 1)
        if scope == "exposure":
            snap = saved_snapshot(db, config)
            if snap is None and not connection_ready(config):
                local = ADAPTERS["assets"][0] | select(HostEndpoint.id).exists()
                return "ready" if db.scalar(select(local)) else "disabled"
        elif not config or not config.enabled:
            return "disabled"
        else:
            snap = snapshot(db)
        if not snap or not isinstance(snap.snapshot_set, dict):
            return "unavailable"
        if scope == "firewall_access" and not has_policy(db, snap.id):
            return "unavailable"
        return "ready"
    if scope == "software":
        if db.scalar(select(_inventory_ready())):
            return "ready"
        configured = select(KscSnapshot.id).exists() | select(KscConnection.id).exists()
        return "unavailable" if db.scalar(select(configured)) else "disabled"
    source = cast(Source, "assets" if scope == "owners" else scope)
    if source not in ADAPTERS:
        return "unsupported"
    if db.scalar(select(ADAPTERS[source][0])):
        return "ready"
    if source == "av" and db.scalar(select(select(KscConnection.id).exists())):
        return "unavailable"
    if source == "accounts" and db.scalar(select(select(AdConnection.id).exists())):
        return "unavailable"
    return "disabled"


def capabilities(db: Session, settings: Settings, scopes: frozenset[str]) -> Capabilities:
    states: dict[str, State] = {}
    for scope in SCOPES:
        if scope not in scopes:
            states[scope] = "forbidden"
            continue
        try:
            with db.begin_nested():
                states[scope] = _state(db, settings, scope)
        except (SQLAlchemyError, HTTPException, OSError, TypeError, ValueError, OverflowError, KeyError):
            states[scope] = "unavailable"
    return Capabilities(capabilities=states)
