"""Saved KSC group assignments and compact, host-scoped policy journal evidence."""
from __future__ import annotations

import gzip
import re
from collections import Counter, defaultdict
from pathlib import Path

import ijson
from ijson.common import ObjectBuilder
from sqlalchemy import case, func, select

from api.export_files import is_gzip
from api.modules.assets.core.external_dns import fqdn
from api.modules.ksc.core.export import ExportIndex, parse_export, unwrap
from api.modules.ksc.models import KscChange, KscHost, KscPolicy, KscPolicyScope
from api.modules.ksc.services.snapshots import snapshot_path

_FAILED_GROUP = re.compile(r"^(?:effective_policies\[(\d+)\]|политики группы (\d+)):", re.IGNORECASE)


def _inventory(path):
    # A retained KSC archive can contain gigabytes of unrelated software and policy settings.
    sections = {"format", "server", "groups", "hosts", "policies", "effective_policies"}
    raw = {}
    with (gzip.open(path, "rb") if is_gzip(path) else path.open("rb")) as stream:
        events = iter(ijson.parse(stream))
        for prefix, event, value in events:
            if prefix not in sections or event == "map_key":
                continue
            if event in ("start_map", "start_array"):
                builder = ObjectBuilder()
                builder.event(event, value)
                for subpath, kind, part in events:
                    builder.event(kind, part)
                    if subpath == prefix and kind in ("end_map", "end_array"):
                        break
                value = builder.value
            raw[prefix] = value
    return parse_export(raw)


def _policy_refs(export):
    catalog = {str(unwrap(row["KLPOL_ID"])): row for row in export.policies if "KLPOL_ID" in row}
    failed = {m.group(1) or m.group(2) for warning in export.server.warnings if (m := _FAILED_GROUP.match(warning))}
    scopes = {}
    for group, rows in export.effective_policies.items():
        if group in failed:
            continue
        refs = {}
        for row in rows:
            pid = unwrap(row.get("KLPOL_ID"))
            if not str(pid).isdecimal():
                break
            base = catalog.get(str(pid), {})
            active = unwrap(row.get("KLPOL_ACTIVE", base.get("KLPOL_ACTIVE")))
            if active is False or active == 0:
                continue
            name = unwrap(row.get("KLPOL_DN") or base.get("KLPOL_DN"))
            if not name:
                break
            refs[int(pid)] = {"id": int(pid), "name": str(name)}
        else:
            scopes[group] = [refs[pid] for pid in sorted(refs)]
    return scopes


def _retained_inventory(db, snapshot_id):
    h, p, scope = KscHost, KscPolicy, KscPolicyScope
    hosts = db.execute(
        select(h.host_id, h.name, h.fqdn, h.group_id, h.group_path).where(h.snapshot_id == snapshot_id)
    ).all()
    scopes = defaultdict(dict)
    incomplete = set()
    rows = db.execute(
        select(scope.group_id, scope.policy_id, p.name, p.active).select_from(scope)
        .outerjoin(p, (p.snapshot_id == scope.snapshot_id) & (p.policy_id == scope.policy_id))
        .where(scope.snapshot_id == snapshot_id)
    )
    for gid, pid, name, active in rows:
        if not name:
            incomplete.add(gid)
        elif active:
            scopes[gid][pid] = {"id": pid, "name": name}
    # The normalized scope table has no marker for a successful read of an empty group.
    policies = {str(gid): [items[pid] for pid in sorted(items)] for gid, items in scopes.items() if gid not in incomplete}
    # Older imports converted a missing group id to zero before persisting the host.
    return [(hid, name, dns, gid if gid and gid > 0 else None, path) for hid, name, dns, gid, path in hosts], policies


def ksc_observations(db, snapshot, data_dir: Path):
    path = snapshot_path(data_dir, snapshot.id)
    try:
        export = _inventory(path)
    except FileNotFoundError:
        if db is None:
            raise
        hosts, scopes = _retained_inventory(db, snapshot.id)
    else:
        hosts = [(h.host_id, h.name, h.fqdn, unwrap(h.raw.get("KLHST_WKS_GROUPID")), h.group_path)
                 for h in ExportIndex(export).hosts]
        scopes = _policy_refs(export)
    dns_counts = Counter(fqdn(dns) for _, _, dns, _, _ in hosts)
    ids = Counter(hid.strip().lower() for hid, _, _, _, _ in hosts)
    for host_id, name, host_dns, group_id, group_path in hosts:
        hid = host_id.strip().lower()
        if not hid or ids[hid] != 1:
            continue
        key = f"ksc-id:{snapshot.server_id}:{hid}"
        aliases = [key]
        dns = fqdn(host_dns)
        if dns and dns_counts[dns] == 1:
            aliases.append("host:" + dns)
        fields = {}
        if str(group_id).isdecimal():
            if group_path:
                fields["management_group"] = {"id": int(group_id), "name": group_path}
            if str(group_id) in scopes:
                fields["policies"] = scopes[str(group_id)]
        yield key, host_dns or name or host_id, aliases, fields


def journal_observations(db, previous_id, current_id, previous, current):
    """Yield (host key, field, before, after) for policies scoped to that host at BOTH observations.

    previous/current map object keys to projected field dictionaries. Group-scope journal entries
    describe a particular group; the per-host policies field already captures those transitions.
    """
    change = KscChange
    rows = db.execute(
        select(change.policy_id, change.kind, change.action, func.count())
        .where(change.snapshot_id == current_id, change.prev_snapshot_id == previous_id,
               change.policy_id.is_not(None), change.kind.in_(("policy", "setting", "profile", "net_rule", "exclusion")))
        .group_by(change.policy_id, change.kind, change.action)
        .order_by(change.policy_id, change.kind, change.action)
    )
    counts = defaultdict(dict)
    for pid, kind, action, count in rows:
        counts[pid].setdefault(kind, {})[action] = count
    if not counts:
        return
    for key, now in current.items():
        if key not in previous:
            continue
        old_names = {p["id"]: p["name"] for p in previous[key].get("policies", ())}
        before, after = [], []
        for policy in now.get("policies", ()):
            pid = policy["id"]
            if pid not in counts or pid not in old_names:
                continue
            before.append({"id": pid, "name": old_names[pid], "snapshot_id": previous_id})
            after.append({"id": pid, "name": policy["name"], "snapshot_id": current_id, "changes": counts[pid]})
        if after:
            yield key, "policy_journal", before, after


def global_journal_observations(db, previous_id, current_snapshot):
    """Policy journal entries independent of host attribution, with bounded detail and no payloads."""
    current_id = current_snapshot.id
    pair = (previous_id, current_id)
    p, scope, change = KscPolicy, KscPolicyScope, KscChange
    names = defaultdict(dict)
    for sid, pid, name in db.execute(select(p.snapshot_id, p.policy_id, p.name).where(p.snapshot_id.in_(pair))):
        names[sid][pid] = name
    # A missing effective-policies response also leaves a group out of the native scope journal.
    # For scope transitions, require positive evidence for the same group at both dates.
    groups = defaultdict(dict)
    for sid, path, gid in db.execute(
        select(scope.snapshot_id, scope.group_path, func.min(scope.group_id)).where(scope.snapshot_id.in_(pair))
        .group_by(scope.snapshot_id, scope.group_path).having(func.count(func.distinct(scope.group_id)) == 1)
    ):
        if path:
            groups[sid][path] = gid
    scope_path = case((change.kind == "scope", change.path), else_="")
    rows = db.execute(
        select(change.policy_id, func.max(change.policy_name), change.kind, change.action, scope_path, func.count())
        .where(change.snapshot_id == current_id, change.prev_snapshot_id == previous_id, change.policy_id.is_not(None))
        .group_by(change.policy_id, change.kind, change.action, scope_path)
        .order_by(change.policy_id, change.kind, change.action)
    )
    evidence = defaultdict(dict)
    recorded_names = {}
    for pid, name, kind, action, path, n in rows:
        if kind == "scope" and (path not in groups[previous_id] or groups[previous_id][path] != groups[current_id].get(path)):
            continue
        if kind == "policy" and action in ("added", "removed") and not (names[previous_id] and names[current_id]):
            continue
        recorded_names[pid] = name
        counts = evidence[pid].setdefault(kind, {})
        counts[action] = counts.get(action, 0) + n
    for pid, changes in evidence.items():
        label = names[current_id].get(pid) or recorded_names[pid] or names[previous_id].get(pid) or str(pid)
        before = {"id": pid, "snapshot_id": previous_id}
        if pid in names[previous_id]:
            before["name"] = names[previous_id][pid]
        after = {"id": pid, "snapshot_id": current_id, "changes": changes}
        if pid in names[current_id]:
            after["name"] = names[current_id][pid]
        yield f"ksc-policy:{current_snapshot.server_id}:{pid}", label, [], "policy_journal", before, after
