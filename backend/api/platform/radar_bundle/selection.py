"""Closed, read-only projection of the saved Radar and its dossier evidence."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
from collections import defaultdict, deque
from decimal import Decimal
from itertools import islice
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import func, inspect, literal, select, tuple_

from api.db.models import Base
from api.modules.ad import models as ad_models  # noqa: F401 -- registers the tables
from api.modules.assets import external_scan_models, topology_models  # noqa: F401
from api.modules.ksc import models as ksc_models  # noqa: F401
from api.modules.radar import clusters
from api.modules.radar.models import NettraceConfig, RadarSnapshot
from api.modules.radar.scanfactory import SNAPSHOT
from api.modules.radar.snapshot_document import snapshot_document
from api.modules.vm import sbom_models  # noqa: F401
from api.modules.vm.risk_models import RiskHost, RiskHostCve, asset_risk_host_ids
from api.modules.vm.services.settings import VM_KEY, load_settings
from api.platform.findings import models as finding_models  # noqa: F401

from .errors import BundleError
from .native_selection import AdDirectory, DirectoryFile, ksc_project

RADAR = (
    "radar_server", "radar_snapshot", "radar_address_binding", "radar_nettrace_config",
    "radar_nettrace_snapshot", "radar_nettrace_device", "radar_firewall_entry",
    "radar_publication_access", "radar_nettrace_evaluation", "asset_external_domain",
    "asset_external_domain_ip", "asset_external_scan_bundle", "asset_external_scan_import",
    "asset_external_scan_result",
)
FIREWALL = {"radar_firewall_entry", "radar_publication_access"}
TABLES = (*RADAR, "app_setting", "asset_zone", "network_zone_rule", "network",
          "asset", "asset_observation", "asset_host_link_group", "asset_host_link_member",
          "asset_host_endpoint", "asset_user", "asset_user_host", "asset_user_observation",
          "asset_user_group", "asset_group", "asset_group_member", "asset_group_gpo",
          "asset_os_lifecycle_identity", "asset_os_lifecycle_alias", "asset_os_lifecycle_release",
          "asset_os_lifecycle_source", "asset_os_lifecycle_entitlement",
          "ad_domain", "ad_snapshot", "ad_finding", "ksc_server", "ksc_snapshot", "ksc_host",
          "ksc_policy_scope", "ksc_policy", "ksc_software_inventory", "ksc_software",
          "ksc_software_catalog_version", "vm_ksc_cve", "vm_ref_nvd", "vm_host", "vm_zone",
          "vm_host_cve", "vm_cve", "vm_package_feed", "vm_package_host", "vm_host_cve_coverage",
          "vm_host_sbom_scan", "vm_sbom_confirmed_cve", "vm_import", "vm_finding_state_ref",
          "platform_finding_state")
# Local presence and permissions are always evaluated in the primary installation.
# Isolate unused business tables referenced by the read-only module views.
SHADOW_TABLES = ("asset_read_entry", "asset_read_finding", "asset_read_state", "ksc_profile",
                 "ksc_finding", "ad_ca_data", "platform_finding_settings")
CLEAN_CLUSTER_KEY = clusters.setting_key(NettraceConfig(url=""))


def json_value(value):
    if isinstance(value, dt.datetime) and value.tzinfo is not None:
        return value.astimezone(dt.UTC).isoformat()
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (list, tuple)):
        return [json_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): json_value(v) for k, v in value.items()}
    return value


def _normal(value):
    if not isinstance(value, str):
        return ""
    value = value.strip().lower().rstrip(".")
    try:
        return str(ipaddress.ip_interface(value).ip)
    except ValueError:
        return value


def _endpoint_name(value):
    if not isinstance(value, str):
        return ""
    value = value.strip().split(maxsplit=1)[0] if value.strip() else ""
    try:
        return str(ipaddress.ip_interface(value).ip)
    except ValueError:
        pass
    if not value or value.startswith(("/", "$", "@", "*", "unix:")):
        return ""
    try:
        return _normal(urlsplit(value if "://" in value else "//" + value).hostname)
    except ValueError:
        return ""


_HOST_FIELDS = {"hostname", "host", "fqdn", "names", "domain", "domains", "address", "addresses",
                "external", "internal", "client_ip", "server_ip", "source_ip", "destination_ip", "ip",
                "ips", "ipv4", "ipv6", "listen", "target", "targets", "from_url", "to_url", "final_url",
                "subject_alt_names", "a", "aaaa", "cname", "destination", "dns_names"}


def _terms(doc, field=""):
    if isinstance(doc, dict):
        for key, value in doc.items():
            yield from _terms(value, str(key).lower())
    elif isinstance(doc, list):
        for item in doc:
            yield from _terms(item, field)
    elif field in _HOST_FIELDS:
        if value := _endpoint_name(doc):
            yield value
    elif field == "value" and isinstance(doc, str):
        try:
            yield str(ipaddress.ip_interface(doc).ip)
        except ValueError:
            pass


def _search_text(doc):
    labels = [doc.get("hostname", "")]
    for site in doc.get("servers", []):
        labels.extend(site.get("names", []))
        labels.extend(site.get("listen", []))
        for route in site.get("routes", []):
            labels.extend((route.get("match", ""), route.get("destination", "")))
            labels.extend(t.get("host", "") for t in route.get("targets", []))
    for stream in doc.get("streams", []):
        labels.extend([*stream.get("listen", []), stream.get("destination", "")])
        labels.extend(t.get("host", "") for t in stream.get("targets", []))
    return " ".join(labels).lower()


class Selection:
    def __init__(self, db, data_dir, masker):
        self.db, self.data_dir, self.masker = db, data_dir, masker
        self.tables = Base.metadata.tables
        existing = inspect(db.connection())
        self.firewall = {name for name in FIREWALL if existing.has_table(name)}
        if self.firewall and self.firewall != FIREWALL:
            raise BundleError("В разделе межсетевых экранов Радара отсутствует одна из двух связанных таблиц.")
        self.keys = defaultdict(set)
        self.selected = {}
        self.directories = {}
        self.ad_subjects = defaultdict(set)
        self.latest = {}
        self.ready = False

    def _read(self, table, fields=(), where=None):
        t = self.tables[table]
        q = select(*(t.c[f] for f in fields)) if fields else select(t)
        if table == "radar_nettrace_config" and not fields:
            blanks = {"url": "", "ca_pem": "", "token_encrypted": "", "enabled": False,
                      "next_request_at": None, "next_evaluation_at": None}
            q = select(*(literal(blanks[c.name]).label(c.name) if c.name in blanks else c for c in t.c))
        if where is not None:
            q = q.where(where)
        heavy = {"radar_snapshot", "radar_nettrace_device", "radar_nettrace_evaluation", "asset_external_scan_result",
                 "vm_host_sbom_scan", "vm_package_host"}
        batch = 1 if not fields and table in heavy else 256
        with self.db.execute(q.order_by(*t.primary_key).execution_options(yield_per=batch)) as rows:
            for row in rows.mappings():
                yield dict(row)

    def _chosen(self, table, cols, values, fields=()):
        names = cols.split()
        keys = iter(sorted(values))
        t = self.tables[table]
        col = t.c[names[0]] if len(names) == 1 else tuple_(*(t.c[n] for n in names))
        while batch := list(islice(keys, 500)):
            yield from self._read(table, fields, col.in_(batch))

    def _snapshot(self, row):
        # Exactly the same verified upgrade/fallback as the normal snapshot detail.
        return snapshot_document(RadarSnapshot(**row))

    def _current(self, module, parent):
        t = self.tables[module + "_snapshot"]
        pos = func.row_number().over(partition_by=t.c[parent], order_by=(t.c.collected_at.desc(), t.c.id.desc()))
        ranked = select(t.c[parent], t.c.id, pos.label("position")).subquery()
        return dict(self.db.execute(select(ranked.c[parent], ranked.c.id).where(ranked.c.position == 1)).all())

    def _raw_settings(self):
        url = self.db.scalar(select(NettraceConfig.url).where(NettraceConfig.id == 1))
        cluster_key = clusters.setting_key(NettraceConfig(url=url)) if url is not None else None
        keys = [SNAPSHOT, VM_KEY, *([cluster_key] if cluster_key else [])]
        for row in self._chosen("app_setting", "key", keys):
            if row["key"] == cluster_key:
                row["key"] = CLEAN_CLUSTER_KEY
            elif row["key"] == VM_KEY:
                row["value_json"] = load_settings(self.db).model_dump_json(exclude={"connection"})
            yield row

    def _roots(self):
        roots = set()
        for tab in RADAR:
            if tab in FIREWALL and tab not in self.firewall:
                continue
            for row in self._read(tab):
                if self.masker and tab in {"radar_nettrace_device", *FIREWALL}:
                    self.masker.reserve_ranges(row["document"] if tab == "radar_nettrace_device" else row["data"])
                if tab == "radar_snapshot":
                    roots.update(_terms(self._snapshot(row)))
                elif tab == "asset_external_domain":
                    roots.add(_normal(row["name"]))
                    roots.update(_terms(row["dns"]))
                elif tab != "radar_nettrace_config":
                    roots.update(_terms(row))
        for row in self._raw_settings():
            if row["key"] == SNAPSHOT:
                roots.update(_terms(json.loads(row["value_json"])))
        return {("term", value) for value in roots if value}

    def _graph(self):
        # Index identities and relational keys only, never full reports or shared module rows.
        graph = defaultdict(set)

        def edge(a, b):
            if a[1] not in (None, "") and b[1] not in (None, ""):
                graph[a].add(b)
                graph[b].add(a)

        for r in self._read("asset", ("id", "name", "fqdn", "ip", "preserved_ips", "merged_into")):
            a = ("asset", r["id"])
            edge(a, ("asset", r["merged_into"]))
            for term in [r["name"], r["fqdn"], r["ip"], *(r["preserved_ips"] or [])]:
                edge(a, ("term", _normal(term)))
        for r in self._read("asset_observation", ("asset_id", "source", "source_key", "fqdn", "name", "ip", "ips", "gone_at")):
            if r["gone_at"] is not None:
                continue
            a = ("asset", r["asset_id"])
            for term in [r["fqdn"], r["name"], r["ip"], *(r["ips"] or [])]:
                edge(a, ("term", _normal(term)))
            if r["source"] == "ksc":
                server, _, host = r["source_key"].partition(":")
                if server.isascii() and server.isdecimal() and (snap := self.latest["ksc"].get(int(server))):
                    edge(a, ("ksc_host_key", (snap, host)))
        for r in self._read("asset_user", ("id", "domain", "merged_into")):
            edge(("user", r["id"]), ("user", r["merged_into"]))
        for r in self._read("asset_user_host", ("user_id", "asset_id")):
            edge(("user", r["user_id"]), ("asset", r["asset_id"]))
        user = self.tables["asset_user"]
        membership = self.tables["asset_user_group"]
        pairs = select(user.c.id, user.c.domain, membership.c.group_sid).join(membership, membership.c.user_id == user.c.id)
        for uid, domain, sid in self.db.execute(pairs.execution_options(yield_per=256)):
            if sid:
                edge(("user", uid), ("group_sid", (domain, sid)))
        for r in self._read("asset_group", ("id", "domain", "sid", "host_asset_id")):
            g = ("group", r["id"])
            if r["sid"]:
                edge(g, ("group_sid", (r["domain"], r["sid"])))
            edge(g, ("asset", r["host_asset_id"]))
        for r in self._read("asset_group_member", ("group_id", "member_group_id", "asset_id", "user_id")):
            g = ("group", r["group_id"])
            for kind, field in (("group", "member_group_id"), ("asset", "asset_id"), ("user", "user_id")):
                edge(g, (kind, r[field]))
        for r in self._read("asset_group_gpo", ("domain", "group_sid", "hosts")):
            if r["group_sid"]:
                for name in r["hosts"] or []:
                    edge(("group_sid", (r["domain"], r["group_sid"])), ("term", _normal(name)))
        for r in self._read("asset_host_link_member", ("group_id", "asset_id")):
            edge(("link", r["group_id"]), ("asset", r["asset_id"]))
        for r in self._read("asset_host_endpoint", ("group_id", "address", "target_ip", "record_asset_id", "target_host_id")):
            g = ("link", r["group_id"])
            for field in ("address", "target_ip"):
                edge(g, ("term", _normal(r[field])))
            for field in ("record_asset_id", "target_host_id"):
                edge(g, ("asset", r[field]))
        ids = self.latest["ksc"].values()
        for r in self._chosen("ksc_host", "snapshot_id", ids, ("snapshot_id", "host_id", "group_id")):
            if r["group_id"] is not None:
                edge(("ksc_host_key", (r["snapshot_id"], r["host_id"])), ("ksc_group", (r["snapshot_id"], r["group_id"])))
        return graph

    def _directory(self, module, snap):
        key = module, snap
        if key not in self.directories:
            owner = "domain_id" if module == "ad" else "server_id"
            row = next(self._chosen(module + "_snapshot", "id", [snap], ("sha256", "collected_at", owner)))
            scope = {}
            if module == "ksc":
                scope["host_ids"] = {host for s, host in self.keys["ksc_host_key"] if s == snap}
                scope["group_ids"] = {gid for s, gid in self.keys["ksc_group"] if s == snap}
            file = DirectoryFile(module, snap, self.data_dir, row["sha256"] if self.masker else None, **scope)
            section = file.data if module == "ad" else file.data["server"]
            try:
                stamp = dt.datetime.fromisoformat(section["collected_at"])
                if stamp.tzinfo is None:
                    stamp = stamp.replace(tzinfo=dt.UTC)
                same_time = stamp == row["collected_at"]
            except (ValueError, KeyError, TypeError):
                same_time = False
            model, field = ("ad_domain", "sid") if module == "ad" else ("ksc_server", "name")
            record = next(self._chosen(model, "id", [row[owner]], (field,)), None)
            identity = file.data["domain"]["sid"] if module == "ad" else section["name"]
            if not same_time or record is None or record[field] != identity:
                raise BundleError(f"Снимок {module.upper()} №{snap}: источник или время сбора в файле расходятся с БД.")
            self.directories[key] = file
        return self.directories[key]

    def _discover(self):
        self.latest = {"ad": self._current("ad", "domain_id"), "ksc": self._current("ksc", "server_id")}
        graph = self._graph()
        pending = deque(self._roots())
        idx = {}
        inspected = defaultdict(set)
        while pending:
            while pending:
                kind, key = pending.popleft()
                if key in self.keys[kind]:
                    continue
                self.keys[kind].add(key)
                pending.extend(graph.pop((kind, key), ()))
            for table, kind, col, field in (("asset_observation", "asset", "asset_id", "extra"),
                                            ("asset_user_observation", "user", "user_id", "data")):
                new = self.keys[kind] - inspected[kind]
                inspected[kind].update(new)
                for r in self._chosen(table, col, new, ("source", "source_key", field, "gone_at")):
                    info = r[field] or {}
                    if r["source"] != "ad" or r["gone_at"] is not None or not isinstance(info.get("domain_id"), int):
                        continue
                    domain = info["domain_id"]
                    self.keys["ad_domain"].add(domain)
                    if not (snap := self.latest["ad"].get(domain)):
                        continue
                    if snap not in idx:
                        idx[snap] = AdDirectory(self._directory("ad", snap).data)
                    if r["source_key"] in self.ad_subjects[snap]:
                        continue
                    self.ad_subjects[snap].add(r["source_key"])
                    domain_name = idx[snap].doc["domain"].get("dns_root", "").lower()
                    for name in idx[snap].membership([r["source_key"]]):
                        group = idx[snap].by_dn.get(name, {})
                        if group.get("class") == "group" and group.get("sid"):
                            node = ("group_sid", (domain_name, group["sid"]))
                            if node[1] not in self.keys[node[0]]:
                                pending.append(node)

    def _scope(self, table, cols, keys):
        self.selected[table] = cols, set(keys)

    def _values(self, table, *fields):
        cols, keys = self.selected[table]
        result = set()
        for row in self._chosen(table, cols, keys, fields):
            key = tuple(row.values())
            if all(v is not None for v in key):
                result.add(key[0] if len(key) == 1 else key)
        return result

    def _prepare(self):
        if self.ready:
            return
        self._discover()
        k = self.keys
        for tab, col, group in (
            ("asset", "id", "asset"), ("asset_observation", "asset_id", "asset"),
            ("asset_user", "id", "user"), ("asset_user_host", "user_id", "user"),
            ("asset_user_group", "user_id", "user"), ("asset_user_observation", "user_id", "user"),
            ("asset_group", "id", "group"), ("asset_group_member", "group_id", "group"),
            ("asset_group_gpo", "domain group_sid", "group_sid"),
            ("asset_host_link_group", "id", "link"), ("asset_host_link_member", "group_id", "link"),
            ("asset_host_endpoint", "group_id", "link"), ("ad_domain", "id", "ad_domain"),
            ("ksc_host", "snapshot_id host_id", "ksc_host_key"), ("ksc_policy_scope", "snapshot_id group_id", "ksc_group"),
            ("ksc_software_inventory", "snapshot_id host_id", "ksc_host_key"),
        ):
            self._scope(tab, col, k[group])
        for tab in ("asset_os_lifecycle_identity", "asset_os_lifecycle_entitlement", "vm_host_sbom_scan", "vm_sbom_confirmed_cve"):
            self._scope(tab, "asset_id", k["asset"])
        self._scope("network", "id", self._values("asset", "network_id"))
        self._scope("network_zone_rule", "id", self._values("network", "zone_rule_id"))
        self._scope("asset_zone", "name", self._values("network", "zone") | self._values("network_zone_rule", "zone"))
        self._scope("asset_os_lifecycle_alias", "product key", self._values("asset_os_lifecycle_identity", "product", "key"))
        self._scope("asset_os_lifecycle_release", "product cycle", self._values("asset_os_lifecycle_alias", "product", "cycle")
                    | self._values("asset_os_lifecycle_entitlement", "product", "cycle"))
        self._scope("asset_os_lifecycle_source", "id", self._values("asset_os_lifecycle_release", "source_id"))
        self._scope("ad_snapshot", "id", self.ad_subjects)
        self._scope("ad_finding", "snapshot_id identity_sid", ((sid, key) for sid, keys in self.ad_subjects.items() for key in keys))
        self._scope("ksc_snapshot", "id", {snap for snap, _ in k["ksc_host_key"]})
        observed = self._values("asset_observation", "source", "source_key")
        server_keys = {key.partition(":")[0] for source, key in observed if source == "ksc" and ":" in key}
        self._scope("ksc_server", "id", self._values("ksc_snapshot", "server_id")
                    | {int(key) for key in server_keys if key.isascii() and key.isdecimal()})
        self._scope("ksc_policy", "snapshot_id policy_id", self._values("ksc_policy_scope", "snapshot_id", "policy_id"))
        self._scope("ksc_software", "inventory_id", self._values("ksc_software_inventory", "id"))
        self._scope("vm_ksc_cve", "software_id", self._values("ksc_software", "id"))
        self._scope("vm_ref_nvd", "cve_id", self._values("vm_ksc_cve", "cve_id"))
        self._scope("ksc_software_catalog_version", "snapshot_id", self._values("ksc_snapshot", "id"))
        self.ksc_row_ids = self._values("ksc_host", "id")
        vm_keys = {key for source, key in observed if source == "vm"}
        self._scope("vm_host", "hostname ip", (tuple(key.rsplit("|", 1)) for key in vm_keys if "|" in key))
        self._scope("vm_host_cve", "host_id", self._values("vm_host", "id"))
        self._scope("vm_cve", "cve_id", self._values("vm_host_cve", "cve_id") | self._values("vm_sbom_confirmed_cve", "cve_id"))
        self._scope("vm_zone", "name", self._values("network", "zone") | self._values("vm_host", "zone"))
        for tab in ("vm_host_cve_coverage", "vm_package_host"):
            self._scope(tab, "source_key", vm_keys)
        self._scope("vm_package_feed", "kind", self._values("vm_package_host", "kind"))
        imp = self.tables["vm_import"]
        latest_import = self.db.scalar(select(imp.c.id).order_by(imp.c.finished_at.desc(), imp.c.id.desc()).limit(1)) if vm_keys else None
        self._scope("vm_import", "id", [] if latest_import is None else [latest_import])
        hosts = {r["id"]: (r["hostname"], r["ip"]) for r in self._chosen("vm_host", *self.selected["vm_host"], ("id", "hostname", "ip"))}
        pairs = {(*hosts[hid], cve) for hid, cve in self._values("vm_host_cve", "host_id", "cve_id")}
        sbom_ids = iter(self._values("vm_sbom_confirmed_cve", "asset_id"))
        while batch := list(islice(sbom_ids, 500)):
            # The view chooses a live VM host or a synthetic asset:<id> state key.
            risks = (select(RiskHost.state_hostname, RiskHost.ip, RiskHostCve.cve_id)
                     .join(RiskHostCve, RiskHostCve.host_id == RiskHost.id)
                     .where(RiskHost.id.in_(asset_risk_host_ids(batch))))
            pairs.update(tuple(row) for row in self.db.execute(risks.execution_options(yield_per=256)))
        self._scope("vm_finding_state_ref", "hostname ip cve_id", pairs)
        state_ids = self._values("vm_finding_state_ref", "state_id")
        ad_domains = {snap: domain for domain, snap in self.latest["ad"].items()}
        states = {("ad", ad_domains[snap], key) for snap, key in self._values("ad_finding", "snapshot_id", "key")}
        states.update(("vm", 0, "|".join(pair)) for pair in pairs)
        state_ids.update(r["id"] for r in self._chosen("platform_finding_state", "module scope_id key", states, ("id",)))
        self._scope("platform_finding_state", "id", state_ids)
        self.ready = True

    def mask(self, table, row):
        row = json_value(row)
        return self.masker.row(table, row) if self.masker else row

    def native_documents(self):
        self._prepare()
        for snap, keys in self.ad_subjects.items():
            file = self._directory("ad", snap)
            file.check()
            yield "ad", snap, AdDirectory(file.data).project(keys)
        for snap in sorted(self._values("ksc_snapshot", "id")):
            file = self._directory("ksc", snap)
            file.check()
            hosts = {host for s, host in self.keys["ksc_host_key"] if s == snap}
            groups = {gid for s, gid in self.keys["ksc_group"] if s == snap}
            policies = {str(pid) for s, pid in self.selected["ksc_policy"][1] if s == snap}
            yield "ksc", snap, ksc_project(file.data, hosts, groups, policies)

    def native(self):
        for module, snap, doc in self.native_documents():
            yield module, snap, self.masker.native(module, doc) if self.masker else doc

    def rows(self):
        self._prepare()
        for tab in TABLES:
            if tab in FIREWALL and tab not in self.firewall:
                continue
            if tab in RADAR:
                rows = self._read(tab)
            elif tab == "app_setting":
                rows = self._raw_settings()
            else:
                rows = self._chosen(tab, *self.selected[tab])
            for row in rows:
                if tab == "radar_server":
                    row["search_text"] = ""
                elif tab == "radar_snapshot":
                    row["document"] = self._snapshot(row)
                elif tab == "ksc_software_catalog_version":
                    row["host_ids"] = [hid for hid in row["host_ids"] if hid in self.ksc_row_ids]
                    if not row["host_ids"]:
                        continue
                elif tab == "ad_snapshot":
                    row["ca_data_id"] = None
                elif tab == "radar_nettrace_evaluation":
                    row["run_id"] = None
                yield tab, self.mask(tab, row)


def iter_rows(db, data_dir, masker):
    yield from Selection(db, data_dir, masker).rows()


def iter_native(db, data_dir, masker):
    yield from Selection(db, data_dir, masker).native()


def topology(db, data_dir, masker_or_None):
    from .topology import fingerprints
    return fingerprints(Selection(db, data_dir, masker_or_None))
