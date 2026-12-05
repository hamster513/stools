"""Computer observations from the saved directory export."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path
from uuid import UUID

from sqlalchemy import select

from api.modules.ad.core.account_groups import TRUNCATION_SIZES
from api.modules.ad.core.export import GPO_FLAG_MACHINE_DISABLED, ExportIndex, load_export_path
from api.modules.ad.core.gpo_files import parse_gplink
from api.modules.ad.core.gpo_rights import host_id
from api.modules.ad.models import AdFinding
from api.modules.ad.services.snapshots import snapshot_path
from api.modules.assets.core.external_dns import fqdn

# Escaped commas in an LDAP relative distinguished name are data.
_RDN = re.compile(r"(?:[^,\\]|\\.)+")


def _machine_digest(idx, policy):
    data = idx.gpo_data(policy)
    required = {"registry", "gpp", "audit", "scripts"}
    if (data is None or data.notes or not required.issubset(data.model_fields_set)
            or "sysvol" not in idx.export.model_fields_set):
        return None
    # Preserve instruction order within each policy. Never persist registry values or script arguments.
    contents = {
        section: [row.model_dump() for row in getattr(data, section)
                  if getattr(row, "scope", "machine").lower() in ("machine", "computer")]
        for section in sorted(required)
    }
    contents["security_template"] = idx.inf_sections(policy)
    encoded = json.dumps(contents, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _group_memberships(idx):
    groups = idx.objects("group")
    if not groups or any(not g.sid or "member" not in g.model_fields_set or
                         len(g.member) in TRUNCATION_SIZES for g in groups):
        return None
    members = defaultdict(list)
    for group in sorted(groups, key=lambda g: g.sid):
        ref = {"id": group.sid, "name": group.sam or group.name or group.rdn_value}
        for member in {dn.lower() for dn in group.member}:
            members[member].append(ref)
    return members


def _scoped_policies(idx):
    root = idx.export.domain.dn.lower()

    @cache
    def policy(dn):
        obj = idx.get(dn)
        if obj is None or obj.cls != "groupPolicyContainer" or "flags" not in obj.model_fields_set:
            return None
        return obj, {"id": dn, "name": obj.displayName or obj.rdn_value}, _machine_digest(idx, obj)

    @cache
    def fields(parent):
        linked = {}
        blocked = False
        for match in _RDN.finditer(parent):
            dn = parent[match.start():]
            if dn != root and not dn.startswith("ou="):
                continue
            node = idx.get(dn)
            if (node is None or node.gpLink is None or
                    (dn != root and "gpOptions" not in node.model_fields_set)):
                return {}
            links = parse_gplink(node.gpLink)
            if node.gpLink.strip() and (not links or len(links) != node.gpLink.count("[")):
                return {}
            for target, disabled, enforced in links:
                if disabled or (blocked and not enforced):
                    continue
                info = policy(target)
                if info is None:
                    return {}
                if not (info[0].flags or 0) & GPO_FLAG_MACHINE_DISABLED:
                    linked[target] = info
            blocked |= bool((node.gpOptions or 0) & 1)
            if dn == root:
                ordered = [linked[key] for key in sorted(linked)]
                result = {"policies": [ref for _, ref, _ in ordered]}
                if all(digest is not None for _, _, digest in ordered):
                    result["policy_content"] = [
                        {"name": ref["name"], "id": ref["id"], "sha256": digest} for _, ref, digest in ordered
                    ]
                return result
        return {}

    return fields


def _retained_computers(db, snapshot):
    # These checks use account_finding on a computer; other checks can name a trustee SID and a different target.
    rows = db.execute(
        select(AdFinding.identity_sid, AdFinding.identity, AdFinding.target)
        .where(AdFinding.snapshot_id == snapshot.id, AdFinding.check.in_(
            ("InactiveComputers", "ComputerPasswordAge", "ObsoleteOs", "DcDelegation")))
        .distinct()
    )
    by_sid = defaultdict(dict)
    for sid, label, dn in rows:
        if not sid or not re.fullmatch(r"S-\d+(?:-\d+)+", sid, re.IGNORECASE):
            continue
        by_sid[sid.lower()][dn.lower()] = label
    for sid, names in by_sid.items():
        if len(names) != 1:
            continue
        dn, label = next(iter(names.items()))
        first = _RDN.match(dn)
        if first and first.end() < len(dn):
            key = "ad-sid:" + sid
            yield key, label or sid, [key], {"ou": dn[first.end() + 1:]}


def ad_observations(db, snapshot, data_dir: Path):
    path = snapshot_path(data_dir, snapshot.id)
    try:
        idx = ExportIndex(load_export_path(path))
    except FileNotFoundError:
        if db is None:
            raise
        yield from _retained_computers(db, snapshot)
        return
    computers = idx.objects("computer")
    dns_counts = Counter(fqdn(c.dNSHostName) for c in computers)
    sid_counts = Counter(c.sid.lower() for c in computers if c.sid)
    memberships = _group_memberships(idx)
    scoped = _scoped_policies(idx)
    for c in computers:
        aliases = []
        if c.sid and sid_counts[c.sid.lower()] > 1:
            continue
        if c.sid and re.fullmatch(r"S-\d+(?:-\d+)+", c.sid, re.IGNORECASE):
            aliases.append("ad-sid:" + c.sid.lower())
        try:
            guid = UUID(str(getattr(c, "objectGUID", "")))
        except ValueError:
            pass
        else:
            aliases.append("ad-guid:" + str(guid))
        if not aliases:
            continue
        dns = fqdn(c.dNSHostName)
        if dns and dns_counts[dns] == 1:
            aliases.append("host:" + dns)

        fields = {}
        dn = c.dn.lower()
        first = _RDN.match(dn)
        if first and first.end() < len(dn):
            parent = dn[first.end() + 1:]
            fields["ou"] = parent
            fields.update(scoped(parent))
        if memberships is not None:
            fields["groups"] = memberships.get(dn, [])
        if c.primaryGroupID is not None:
            fields["primary_group"] = idx.domain_rid_sid(c.primaryGroupID)
        yield aliases[0], host_id(c), aliases, fields
