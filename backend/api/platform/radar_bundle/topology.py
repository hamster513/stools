"""Order-independent fingerprints of actual application relations and path resolution."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import defaultdict
from itertools import islice

from sqlalchemy import String, and_, cast, func, select

from api.modules.ad.core.account_groups import account_groups
from api.modules.ad.core.export import AdExport, ExportIndex
from api.modules.assets.models import Asset
from api.modules.ksc.core.export import ExportIndex as KscIndex
from api.modules.ksc.core.export import parse_export as parse_ksc
from api.modules.ksc.core.policy_index import scope_rows
from api.modules.radar.catalog import catalog_asset
from api.modules.radar.destinations import DestinationIndex, _address
from api.modules.radar.models import NettraceSnapshot
from api.modules.radar.paths import interface_ipv4, listen_address
from api.modules.radar.publication_checks import latest_checks
from api.modules.radar.publication_hosts import exact_destination_assets
from api.modules.vm.services.settings import load_settings
from api.platform.search.graph_risk import _user_risks
from api.platform.search.policies import applicable_links
from api.platform.services.host_risk import host_risk_scores

from .domain_walk import domain_paths
from .errors import BundleError
from .selection import _normal, json_value
from .topology_kinds import NETTRACE_COLLECTIONS, REQUIRED_KINDS, ROW_EDGES


class Evidence:
    def __init__(self, storage):
        self.db = storage
        self.db.execute("CREATE TABLE evidence(kind TEXT, digest BLOB)")

    def add(self, kind, *record):
        encoded = json.dumps(json_value(record), sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        self.db.execute("INSERT INTO evidence VALUES (?, ?)", (kind, hashlib.sha256(encoded).digest()))

    def finish(self):
        # Compact masked digests go to a temporary DB, including duplicates.
        # Identifiers, customer names and source payloads never enter this file.
        # A valid, completely empty Radar still has measurable zero counts.
        empty = hashlib.sha256().hexdigest()
        result = {k: {"count": 0, "sha256": empty} for k in REQUIRED_KINDS}
        digest = hashlib.sha256()
        previous = None
        count = 0
        for kind, value in self.db.execute("SELECT kind,digest FROM evidence ORDER BY kind,digest"):
            if previous is not None and previous != kind:
                result[previous] = {"count": count, "sha256": digest.hexdigest()}
                count, digest = 0, hashlib.sha256()
            digest.update(value)
            count += 1
            previous = kind
        if previous is not None:
            result[previous] = {"count": count, "sha256": digest.hexdigest()}
        return result


def _row_evidence(sel, evidence):
    counts = defaultdict(int)
    for tab, row in sel.rows():
        counts[tab] += 1
        if tab in ROW_EDGES:
            evidence.add(tab, *(row.get(k) for k in ROW_EDGES[tab].split()))
        if tab == "app_setting":
            evidence.add(tab, row["key"], json.loads(row["value_json"]))
        elif tab == "radar_snapshot":
            doc = row["document"]
            for index, site in enumerate([*doc.get("servers", []), *doc.get("streams", [])]):
                evidence.add("nginx.site", row["id"], index, site.get("names"), site.get("listen"))
                for pos, route in enumerate(site.get("routes", [site])):
                    evidence.add("nginx.route", row["id"], index, pos, route.get("action"), route.get("match"),
                                 route.get("destination"), route.get("targets", []))
        elif tab == "radar_nettrace_device":
            doc = row["document"]
            for field in NETTRACE_COLLECTIONS:
                for index, item in enumerate(doc.get(field, [])):
                    evidence.add("nettrace." + field, row["id"], index, item)
    if sel.masker is None:
        # A forged extra row could otherwise be invisible to the same closure query
        # that generated the archive, yet reachable via a direct private-schema ID.
        for table in sel.selected:
            size = sel.db.scalar(select(func.count()).select_from(sel.tables[table]))
            if size != counts[table]:
                raise BundleError("Обнаружены записи вне связей среза в таблице " + table + ".")


def _catalog(sel):
    assets = defaultdict(list)
    addresses = defaultdict(set)
    for row in sel._chosen("asset", *sel.selected["asset"], ("id", "name", "fqdn", "ip", "merged_into", "preserved_ips", "updated_at")):
        if row["merged_into"] is not None:
            continue
        asset = Asset(**row)
        for name in {_normal(asset.name), _normal(asset.fqdn), _normal(asset.ip)} - {""}:
            assets[name].append(asset)
        addresses[asset.id].update([asset.ip, *(asset.preserved_ips or [])])
    for row in sel._chosen("asset_observation", *sel.selected["asset_observation"], ("asset_id", "gone_at", "ip", "ips")):
        if row["gone_at"] is None:
            addresses[row["asset_id"]].update([row["ip"], *(row["ips"] or [])])
    manual = {r["server_id"]: r["addresses"] for r in sel._read("radar_address_binding")}
    latest = {r["latest_snapshot_id"] for r in sel._read("radar_server", ("latest_snapshot_id",)) if r["latest_snapshot_id"]}
    catalog, clean_addresses = [], {}
    for r in sel._chosen("radar_snapshot", "id", latest):
        doc = sel._snapshot(r)
        clean = sel.mask("radar_snapshot", {**r, "document": doc})["document"]
        owner = doc["hostname"]
        clean_addresses[_normal(owner)] = clean["hostname"]
        asset, ambiguous = catalog_asset(assets.get(_normal(owner), []), owner)
        sources = {h["ip"]: "server_addr_map" for h in doc.get("server_addr_hints", [])}
        sources.update({ip: "manual" for ip in manual.get(r["server_id"], [])})
        if asset:
            sources.update({ip: "assets" for v in addresses[asset["id"]] if (ip := interface_ipv4(v))})
        for kind in ("servers", "streams"):
            for site, masked_site in zip(doc.get(kind, []), clean.get(kind, []), strict=True):
                for raw in site.get("listen", []):
                    if ip := listen_address(raw):
                        sources[ip] = "config_listen"
                for route, masked in zip(site.get("routes", [site]), masked_site.get("routes", [masked_site]), strict=True):
                    for target, mt in zip(route.get("targets", []), masked.get("targets", []), strict=True):
                        if addr := _address(target):
                            clean_addresses[addr] = _address(mt)
        catalog.append({"snapshot_id": r["id"], "server_id": r["server_id"], "hostname": owner,
                        "addresses": [{"ip": k, "source": v} for k, v in sources.items()],
                        "asset": asset, "asset_ambiguous": ambiguous,
                        "sites": doc.get("servers", []), "streams": doc.get("streams", [])})
    return catalog, clean_addresses


def _paths(sel, ev):
    catalog, aliases = _catalog(sel)
    index = DestinationIndex(catalog, trace=True)

    def mapped(value):
        if not value:
            return value
        if value in aliases:
            return aliases[value]
        return sel.masker.host(value) if sel.masker else value

    for r in sel._read("asset_external_domain"):
        paths, unresolved = domain_paths(r["name"], r["sources"], catalog, index)
        clean = sel.mask("asset_external_domain", r)
        for missing in unresolved:
            ev.add("domain.unresolved", clean["name"], missing.get("snapshot_id"))
        for path in paths:
            key = clean["name"]
            ref = [(s.get("snapshot_id"), s.get("site"), s.get("line")) for s in path["steps"]]
            ev.add("domain.path", key, ref, path["status"], path["ambiguous"], mapped(path["address"]),
                   mapped(path.get("owner")), path.get("port"))
    snapshot_rows = {r["id"]: NettraceSnapshot(**r) for r in sel._read("radar_nettrace_snapshot", ("id", "generation", "snapshot_set_id"))}
    for dev in sel._read("radar_nettrace_device"):
        doc = dev["document"]
        clean = sel.mask("radar_nettrace_device", dev)["document"]
        rules = {r["id"]: r for r in doc.get("rules", []) if r.get("id")}
        snap = snapshot_rows[dev["snapshot_id"]]
        for start in range(0, len(doc.get("publications", [])), 128):
            items = [{"publication": p, "device_id": dev["device_id"], "device_row_id": dev["id"]}
                     for p in doc["publications"][start:start + 128]]
            latest_checks(sel.db, snap, items)
            resolutions = {}
            endpoints = set()
            for i, item in enumerate(items, start):
                pub = item["publication"]
                found = index.resolve(pub, rules.get(pub.get("nat_rule_id")))
                resolutions[i] = found
                endpoints.update(found[0])
            matches = exact_destination_assets(sel.db, endpoints)
            for pos, item in enumerate(items, start):
                pub = item["publication"]
                identity = (dev["id"], pos)
                clean_pub = clean["publications"][pos]
                rule = rules.get(pub.get("nat_rule_id"))
                check = item.get("latest_check") or {}
                ev.add("publication.service", identity, clean_pub.get("external"), clean_pub.get("internal"),
                       pub.get("protocol"), pub.get("ports"), bool(rule), check.get("id"), check.get("verdict"))
                leaves, reasons = resolutions[pos]
                for address, owner in leaves:
                    ambiguous, asset = matches.get(owner or address, (False, None))
                    ev.add("publication.destination", identity, mapped(address), mapped(owner), ambiguous, asset and asset["id"])
                if not leaves and not reasons:
                    ev.add("publication.unresolved", identity, "no_destination")
                for reason in reasons:
                    ev.add("publication.unresolved", identity, reason.code, mapped(reason.server), reason.line)
    for node in range(len(index.sites)):
        server, site, _, port, proto, _ = index.site_details[node]
        index.branches_for(node)
        for next_node, address, owner, dest_port, _, transport in index.hops[node]:
            dest = index.site_details[next_node] if next_node is not None else None
            ev.add("nginx.hop", server["snapshot_id"], site, port, proto, mapped(address), mapped(owner), dest_port,
                   transport, dest[0]["snapshot_id"] if dest else None, dest[1] if dest else None)


def _dossier(sel, ev):
    db, t = sel.db, sel.tables
    levels = load_settings(db).weights.levels
    # Older source workers use CURRENT_DATE in their read-only snapshot.
    # At import the staged view is evaluated for that same calendar day.
    as_of = {"as_of": db.info["radar_as_of"]} if db.info.get("radar_as_of") else {}
    ids = iter(sorted(sel.keys["asset"]))
    while batch := list(islice(ids, 500)):
        for row in db.execute(host_risk_scores(batch, levels.critical, include_vm=True, counts=levels, **as_of)):
            ev.add("asset.risk", *row)
        obs, vm = t["asset_observation"], t["vm_host"]
        vm_links = select(obs.c.asset_id, vm.c.id).join(vm, vm.c.hostname + "|" + vm.c.ip == obs.c.source_key)
        for row in db.execute(vm_links.where(obs.c.source == "vm", obs.c.gone_at.is_(None), obs.c.asset_id.in_(batch))):
            ev.add("asset.vm", *row)
        snap, kh, scope, policy = (t[n] for n in ("ksc_snapshot", "ksc_host", "ksc_policy_scope", "ksc_policy"))
        ksc_links = (select(obs.c.asset_id, kh.c.id, kh.c.group_id, policy.c.id)
                     .select_from(obs).join(snap, snap.c.id.in_(sel.latest["ksc"].values()))
                     .join(kh, and_(kh.c.snapshot_id == snap.c.id, cast(snap.c.server_id, String) + ":" + kh.c.host_id == obs.c.source_key))
                     .outerjoin(scope, and_(scope.c.snapshot_id == kh.c.snapshot_id, scope.c.group_id == kh.c.group_id))
                     .outerjoin(policy, and_(scope.c.snapshot_id == policy.c.snapshot_id, scope.c.policy_id == policy.c.policy_id))
                     .where(obs.c.source == "ksc", obs.c.gone_at.is_(None), obs.c.asset_id.in_(batch)))
        for row in db.execute(ksc_links.execution_options(yield_per=256)):
            ev.add("asset.ksc_policy", *row)
    users = iter(sorted(sel.keys["user"]))
    while user_batch := set(islice(users, 500)):
        for uid, risk in _user_risks(db, user_batch).items():
            ev.add("user.risk", uid, risk.state, risk.level, risk.reason)


def _directory_edges(sel, ev):
    for module, snap, projected in sel.native_documents():
        # Compute membership and GPO applicability independently on the unmasked
        # source. At import the same algorithms run on the staged directory file.
        source = sel._directory(module, snap).data
        if module == "ksc":
            idx = KscIndex(parse_ksc(source))
            clean = sel.masker.native(module, projected) if sel.masker else projected
            hosts = {str(raw["KLHST_WKS_HOSTNAME"]): alias["KLHST_WKS_HOSTNAME"]
                     for raw, alias in zip(projected["hosts"], clean["hosts"], strict=True)}

            def path(value):
                return sel.masker.project("path", value, {}) if sel.masker else value

            for group in projected["groups"]:
                gid = int(group["id"])
                ev.add("ksc.native_group", snap, gid, group.get("parentId"), path(idx.group_path(gid)))
            for host in idx.hosts:
                if host.host_id in hosts:
                    ev.add("ksc.native_host", snap, hosts[host.host_id], host.group_id, path(host.group_path))
            for scope in scope_rows(idx):
                ev.add("ksc.native_policy", snap, scope.group_id, scope.policy_id, scope.own, path(scope.group_path))
            continue
        idx = ExportIndex(AdExport.model_validate(source))
        groups = account_groups(idx).groups
        for key in sel.ad_subjects[snap]:
            subject = idx.by_sid.get(key) or idx.get(key)
            sid = subject.sid if subject and subject.sid else key
            normalized = sel.masker.sid(sid) if sel.masker and sid.startswith("S-") else (
                sel.masker.dn(sid) if sel.masker else sid)
            ev.add("ad.subject", snap, normalized, subject is not None, idx.gpo_link_map is not None)
            for g in groups.get(sid, []):
                group_sid = sel.masker.sid(g["sid"]) if sel.masker else g["sid"]
                ev.add("ad.native_membership", snap, normalized, group_sid, g["direct"], g["primary"])
            if subject:
                for gpo in idx.objects("groupPolicyContainer"):
                    for link in applicable_links(idx, subject, gpo):
                        gpo_dn = sel.masker.dn(gpo.dn) if sel.masker else gpo.dn
                        container = sel.masker.dn(link.container_dn) if sel.masker else link.container_dn
                        ev.add("ad.effective_policy", snap, normalized, gpo_dn.lower(), container.lower(), link.enforced)


def fingerprints(selection):
    storage = sqlite3.connect("")
    try:
        ev = Evidence(storage)
        _row_evidence(selection, ev)
        _paths(selection, ev)
        _dossier(selection, ev)
        _directory_edges(selection, ev)
        return ev.finish()
    finally:
        storage.close()
