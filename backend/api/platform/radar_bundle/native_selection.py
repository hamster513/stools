"""Read the directory evidence needed by dossier views from accepted snapshot files."""
from __future__ import annotations

import gzip
import hashlib
import os
import zlib
from collections import defaultdict
from pathlib import Path

import ijson

from api.modules.ad.core.export import FORMAT as AD_FORMAT
from api.modules.ad.core.export import fsp_sid
from api.modules.ad.core.gpo_files import parse_gplink
from api.modules.ksc.core.export import FORMAT as KSC_FORMAT
from api.modules.ksc.core.export import parent_id, unwrap
from api.platform.search.policies import RDN

from .errors import BundleError

AD_FIELDS = {
    "class", "dn", "sid", "sam", "name", "cn", "displayName", "dNSHostName",
    "userPrincipalName", "primaryGroupID", "gpLink", "gpOptions", "flags",
}
AD_CLASSES = {"computer", "user", "group", "groupPolicyContainer", "domainDNS", "organizationalUnit", "site"}
KSC_HOST = {"KLHST_WKS_HOSTNAME", "KLHST_WKS_GROUPID", "KLHST_WKS_FQDN", "KLHST_WKS_DN"}
KSC_POLICY = {"KLPOL_ID", "KLPOL_DN", "KLPOL_GROUP_ID"}


def _fields(row, keys):
    return {key: row[key] for key in keys if key in row}


def _stamp(stat):
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


class DirectoryFile:
    """Pin an inode, verify gzip integrity and support either original upload digest."""

    def __init__(self, module, snapshot_id, data_dir, expected, *, host_ids=None, group_ids=None):
        self.label = f"Снимок {module.upper()} №{int(snapshot_id)}"
        self.path = Path(data_dir) / module / f"{int(snapshot_id)}.json.gz"
        try:
            with self.path.open("rb") as stored:
                self.stamp = _stamp(os.fstat(stored.fileno()))
                compressed = stored.read(2) == b"\x1f\x8b"
                stored.seek(0)
                if expected:
                    packed = hashlib.file_digest(stored, "sha256").hexdigest()
                    if packed != expected:
                        stored.seek(0)
                        if not compressed:
                            raise BundleError(f"{self.label}: контрольная сумма файла расходится с БД.")
                        with gzip.GzipFile(fileobj=stored) as unpacked:
                            if hashlib.file_digest(unpacked, "sha256").hexdigest() != expected:
                                raise BundleError(f"{self.label}: контрольная сумма файла расходится с БД.")
                    stored.seek(0)
                self.data = _read(stored, compressed, module, host_ids, group_ids)
                self.check()
        except BundleError:
            raise
        except FileNotFoundError:
            raise BundleError(f"{self.label}: обязательный файл отсутствует.") from None
        except (OSError, EOFError, zlib.error):
            raise BundleError(f"{self.label}: не удалось прочитать или распаковать файл.") from None
        except (ValueError, KeyError, TypeError, ijson.JSONError):
            raise BundleError(f"{self.label}: повреждена структура JSON.") from None

    def check(self):
        try:
            unchanged = _stamp(self.path.stat()) == self.stamp
        except OSError:
            unchanged = False
        if not unchanged:
            raise BundleError(f"{self.label}: файл изменился во время экспорта.")


def _read(stored, compressed, module, host_ids, group_ids):
    if compressed:
        with gzip.GzipFile(fileobj=stored) as stream:
            return _read(stream, False, module, host_ids, group_ids)
    # Only scalar fields of required records are retained. Large unrelated policy,
    # credential, ACL and collector sections are skipped by the event parser.
    doc = {"format": None}
    if module == "ad":
        doc.update(domain={}, objects=[], principals={})
        arrays = {"objects": AD_FIELDS}
    else:
        doc.update(server={}, groups=[], hosts=[], policies=[])
        arrays = {"groups": {"id", "parentId", "name", "grp_full_name"}, "hosts": KSC_HOST, "policies": KSC_POLICY}
    rec = {}
    scalars = {"string", "number", "boolean", "null"}
    for path, event, value in ijson.parse(stored, use_float=True):
        if path in ("format", "collected_at") and event == "string":
            doc[path] = value
        section, _, rest = path.partition(".")
        if event in scalars:
            if section == "domain" and rest in ("sid", "dn", "dns_root", "netbios"):
                doc["domain"][rest] = value
            elif section == "server" and rest in ("name", "collected_at"):
                doc["server"][rest] = value
            elif section == "principals" and rest.endswith(".name"):
                doc["principals"][rest[:-5]] = {"name": value}
        scope = None
        if module == "ksc" and section == "effective_policies":
            if event == "start_map" and not rest:
                doc[section] = {}
            key, _, effective = rest.partition(".")
            if not (key.isascii() and key.isdecimal()) or (group_ids is not None and int(key) not in group_ids):
                continue
            if event == "start_array" and not effective:
                doc[section][key] = []
            scope, rest = key, effective
        if (scope is None and section not in arrays) or not rest.startswith("item"):
            continue
        if rest == "item" and event == "start_map":
            rec = {}
        elif rest == "item" and event == "end_map":
            if scope is not None:
                doc[section][scope].append(rec)
            elif section == "hosts" and host_ids is not None and str(rec.get("KLHST_WKS_HOSTNAME")) not in host_ids:
                continue
            elif module != "ad" or rec.get("class") in AD_CLASSES:
                doc[section].append(rec)
        elif event in scalars:
            field = rest.removeprefix("item.")
            # KSC stores some scalars in a {type, value} wrapper.
            if module == "ksc":
                field = field.removesuffix(".value")
            allowed = {"KLPOL_ID", "KLPOL_GROUP_ID"} if scope is not None else arrays[section]
            if field in allowed:
                rec[field] = value
            elif section == "objects" and field in ("member", "member.item") and isinstance(value, str):
                rec.setdefault("member", []).append(value)
    if doc.get("format") != (AD_FORMAT if module == "ad" else KSC_FORMAT):
        raise BundleError(f"Версия файлового снимка {module.upper()} не поддерживается.")
    if module == "ad":
        if not doc.get("collected_at") or not all(doc["domain"].get(k) for k in ("dn", "sid")):
            raise BundleError("В файловом снимке AD отсутствуют обязательные метаданные домена или время сбора.")
    elif not all(doc["server"].get(k) for k in ("name", "collected_at")):
        raise BundleError("В файловом снимке KSC отсутствуют имя сервера или время сбора.")
    return doc


class AdDirectory:
    def __init__(self, doc):
        self.doc = doc
        self.by_dn = {r["dn"].lower(): r for r in doc["objects"]}
        self.by_sid = {r["sid"]: r for r in doc["objects"] if r.get("sid")}
        self.parents = defaultdict(set)
        for row in doc["objects"]:
            if row["class"] == "group":
                for member in row.get("member", []):
                    self.parents[member.lower()].add(row["dn"].lower())
                    if sid := fsp_sid(member):
                        self.parents[sid].add(row["dn"].lower())

    def membership(self, keys):
        selected = set()
        pending = list(keys)
        while pending:
            key = pending.pop()
            row = self.by_sid.get(key) or self.by_dn.get(key.lower())
            lookup = row["dn"].lower() if row else key
            if lookup in selected:
                continue
            selected.add(lookup)
            pending.extend(self.parents.get(lookup, ()))
            if row:
                pending.extend(self.parents.get(row.get("sid"), ()))
                if row.get("primaryGroupID") is not None:
                    pending.append(f"{self.doc['domain']['sid']}-{row['primaryGroupID']}")
        return selected

    def project(self, keys):
        selected = self.membership(keys)
        subjects = [self.by_dn[dn] for dn in selected if dn in self.by_dn]
        ancestors = {self.doc["domain"]["dn"].lower()}
        for row in subjects:
            dn = row["dn"].lower()
            ancestors.update(dn[m.start():] for m in list(RDN.finditer(dn))[1:])
        selected.update(ancestors)
        for dn in ancestors:
            container = self.by_dn.get(dn, {})
            selected.update(link for link, _, _ in parse_gplink(container.get("gpLink") or ""))
        objects = []
        sids = set(keys)
        sids.update(r["sid"] for r in subjects if r.get("sid"))
        for row in self.doc["objects"]:
            if row["dn"].lower() not in selected:
                continue
            item = dict(row)
            if "member" in item:
                item["member"] = [dn for dn in item["member"] if dn.lower() in selected or fsp_sid(dn) in sids]
            objects.append(item)
        # No collected links differs from a successfully collected empty scope.
        if not any(row.get("gpLink") is not None for row in objects) and any(
            row.get("gpLink") is not None for row in self.doc["objects"]
        ):
            root = self.doc["domain"]["dn"].lower()
            for item in objects:
                if item["dn"].lower() == root:
                    item["gpLink"] = ""
                    break
            else:
                objects.append({"class": "domainDNS", "dn": self.doc["domain"]["dn"], "gpLink": ""})
        return {**_fields(self.doc, ("format", "collected_at", "domain")), "objects": objects,
                "principals": {k: v for k, v in self.doc["principals"].items() if k in sids}}


def ksc_project(doc, host_ids, group_ids, policy_ids):
    groups = {int(unwrap(r["id"])): r for r in doc["groups"]}
    pending = list(group_ids)
    selected = set()
    while pending:
        gid = pending.pop()
        if gid in selected or gid not in groups:
            continue
        selected.add(gid)
        pending.append(parent_id(groups[gid]))
    effective = {k: v for k, v in doc.get("effective_policies", {}).items() if int(k) in group_ids}
    policy_ids = policy_ids | {str(p.get("KLPOL_ID")) for rows in effective.values() for p in rows}
    return {**_fields(doc, ("format", "server")),
            "groups": [row for gid, row in groups.items() if gid in selected],
            "hosts": [row for row in doc["hosts"] if str(row.get("KLHST_WKS_HOSTNAME")) in host_ids],
            "policies": [row for row in doc["policies"] if str(row.get("KLPOL_ID")) in policy_ids],
            **({"effective_policies": effective} if "effective_policies" in doc else {})}
