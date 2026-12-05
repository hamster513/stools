"""Whitelisted directory records from already imported AD and KSC snapshots."""

import gzip
import hashlib
import json
import zlib
from contextlib import nullcontext
from pathlib import Path

import ijson
from sqlalchemy import text

from ...export_files import GZIP_MAGIC
from .source_types import FileGap, Source


def _digest(parts):
    return hashlib.sha256(
        json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def _value(record, field):
    value = record.get(field)
    # KSC collectors store some scalar fields in typed {"type": ..., "value": ...} wrappers.
    if isinstance(value, dict) and set(value) == {"type", "value"}:
        value = value["value"]
    return (
        str(value).strip() if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    )


_AD_CLASSES = {
    "user": "пользователь",
    "computer": "компьютер",
    "group": "группа",
    "groupPolicyContainer": "групповая политика GPO",
    "organizationalUnit": "подразделение OU",
    "trustedDomain": "доверие домена",
    "pKIEnrollmentService": "центр сертификации",
    "pKICertificateTemplate": "шаблон сертификата",
    "dnsZone": "зона DNS",
    "subnet": "подсеть",
    "site": "сайт AD",
}
_AD_FIELDS = (
    "class",
    "dn",
    "sid",
    "sam",
    "name",
    "displayName",
    "cn",
    "userPrincipalName",
    "mail",
    "dNSHostName",
    "flatName",
    "trustPartner",
    "operatingSystem",
    "operatingSystemVersion",
    "msPKI-Cert-Template-OID",
    "manager",
)


def _ad_documents(stream):
    for record in ijson.items(stream, "objects.item"):
        if not isinstance(record, dict):
            continue
        fields = {name: _value(record, name) for name in _AD_FIELDS}
        dn, kind = fields["dn"], fields["class"]
        if not dn or not kind:
            continue
        names = [
            fields[k]
            for k in (
                "displayName",
                "dNSHostName",
                "sam",
                "name",
                "cn",
                "userPrincipalName",
                "mail",
                "dn",
                "sid",
                "flatName",
                "trustPartner",
                "msPKI-Cert-Template-OID",
            )
        ]
        aliases = list(dict.fromkeys(filter(None, names)))
        body = " ".join(
            filter(
                None,
                (
                    kind,
                    _AD_CLASSES.get(kind, ""),
                    fields["operatingSystem"],
                    fields["operatingSystemVersion"],
                ),
            )
        )
        yield (
            (kind, dn.casefold()),
            {"title": aliases[0], "aliases": aliases, "body": body, "related": fields["manager"]},
            "summary",
        )


_KSC_SECTIONS = {
    "groups": ("id", "name", "parentId"),
    "tasks": (
        "TASK_UNIQUE_ID",
        "TASK_NAME",
        "TASKID_PRODUCT_NAME",
        "TASK_INFO_PARAMS.DisplayName",
        "TASK_INFO_PARAMS.PRTS_TASK_GROUPID",
    ),
    "licenses": ("KLLIC_PROD_NAME", "KLLIC_KEY_TYPE", "KLLIC_LIMIT_DATE"),
    "secondary_servers": ("KLSRVH_SRV_DN", "KLSRVH_SRV_ADDR", "KLSRVH_SRV_VERSION"),
    "update_agents": ("KLUAGNT_HOST_DN", "KLUAGNT_HOST_NAME", "KLUAGNT_GROUP_ID"),
    "role_assignments": (
        "wstrUserPrincipalName",
        "wstrTrusteeDisplayName",
        "wstrRoleName",
        "wstrRoleDisplayName",
        "wstrGroupName",
    ),
}


def _ksc_sections(stream):
    # Walk all six small sections in one pass; never assemble host_inventory or policy_contents.
    sections = {f"{section}.item": section for section in _KSC_SECTIONS}
    wanted = {}
    for section, fields in _KSC_SECTIONS.items():
        for name in fields:
            prefix = f"{section}.item."
            head, dot, tail = name.partition(".")
            forms = [name, name + ".value"]
            if dot:
                forms.extend([head + ".value." + tail, head + ".value." + tail + ".value"])
            wanted.update({prefix + form: name for form in forms})
    row = None
    for path, event, value in ijson.parse(stream):
        if path in sections:
            if event == "start_map":
                row = {}
            elif event == "end_map" and row is not None:
                yield sections[path], row
                row = None
        elif row is not None and event in ("string", "number") and path in wanted:
            row[wanted[path]] = str(value)


def _ksc_document(section, row, known_groups):
    def get(field):
        return row.get(field, "").strip()

    if section == "groups":
        group_id = get("id")
        if group_id in known_groups:
            return None
        title, aliases = get("name"), [group_id]
        identity, body, related, page = (
            [group_id or title],
            "Группа KSC",
            get("parentId"),
            "policies?tab=groups",
        )
    elif section == "tasks":
        title = get("TASK_INFO_PARAMS.DisplayName") or get("TASK_NAME")
        aliases = [get("TASK_UNIQUE_ID"), get("TASK_NAME")]
        identity, body = [aliases[0] or title], "Задача KSC " + get("TASKID_PRODUCT_NAME")
        related, page = get("TASK_INFO_PARAMS.PRTS_TASK_GROUPID"), "policies?tab=tasks"
    elif section == "licenses":
        title, aliases = get("KLLIC_PROD_NAME"), []
        identity = [title, get("KLLIC_KEY_TYPE"), get("KLLIC_LIMIT_DATE")]
        body, related, page = "Лицензия KSC " + " ".join(identity[1:]), "", "server"
    elif section == "secondary_servers":
        title, aliases = (
            get("KLSRVH_SRV_DN") or get("KLSRVH_SRV_ADDR"),
            [get("KLSRVH_SRV_ADDR")],
        )
        identity, body, related, page = (
            [aliases[0] or title],
            "Подчинённый сервер KSC " + get("KLSRVH_SRV_VERSION"),
            "",
            "server",
        )
    elif section == "update_agents":
        title, aliases = (
            get("KLUAGNT_HOST_DN") or get("KLUAGNT_HOST_NAME"),
            [get("KLUAGNT_HOST_NAME")],
        )
        identity, body, related, page = (
            [aliases[0] or title],
            "Точка распространения KSC",
            get("KLUAGNT_GROUP_ID"),
            "server",
        )
    else:
        title = get("wstrUserPrincipalName") or get("wstrTrusteeDisplayName")
        role = get("wstrRoleDisplayName") or get("wstrRoleName")
        identity, aliases = (
            [title, role, get("wstrGroupName")],
            [get("wstrTrusteeDisplayName"), get("wstrUserPrincipalName")],
        )
        body, related, page = "Назначение роли KSC " + role, get("wstrGroupName"), "server"
    if title:
        return (
            (section, *identity),
            {
                "title": title,
                "aliases": list(dict.fromkeys(filter(None, [title, *aliases]))),
                "body": body.strip(),
                "related": related,
            },
            page,
        )
    return None


def _ksc_documents(stream, known_groups):
    for section, row in _ksc_sections(stream):
        document = _ksc_document(section, row, known_groups)
        if document:
            yield document


def _archives(db, data_dir: Path, area):
    if area == "ad":
        from api.modules.ad.services.snapshots import snapshot_path

        snapshots = """
            SELECT s.id,s.domain_id AS owner,d.dns_root AS owner_name,s.collected_at
            FROM ad_snapshot s JOIN ad_domain d ON d.id=s.domain_id ORDER BY s.domain_id,s.collected_at DESC,s.id DESC
        """
        prefix = "/ad/domains/"
    else:
        from api.modules.ksc.services.snapshots import snapshot_path

        snapshots = """
            SELECT s.id,s.server_id AS owner,d.name AS owner_name,s.collected_at
            FROM ksc_snapshot s JOIN ksc_server d ON d.id=s.server_id ORDER BY s.server_id,s.collected_at DESC,s.id DESC
        """
        prefix = "/ksc/servers/"
    known_groups = {}
    if area == "ksc":
        for snapshot_id, group in db.execute(
            text("""
            SELECT DISTINCT snapshot_id,group_id FROM ksc_host WHERE group_id>=0
            UNION SELECT DISTINCT snapshot_id,group_id FROM ksc_policy_scope WHERE group_id>=0
        """)
        ):
            known_groups.setdefault(snapshot_id, set()).add(str(group))
    owner, seen = None, set()
    for snap in db.execute(text(snapshots)).mappings():
        current = owner != snap["owner"]
        if current:
            owner, seen = snap["owner"], set()
        try:
            with snapshot_path(data_dir, snap["id"]).open("rb") as raw:
                packed = raw.read(2) == GZIP_MAGIC
                raw.seek(0)
                with gzip.GzipFile(fileobj=raw) if packed else nullcontext(raw) as stream:
                    records = (
                        _ad_documents(stream)
                        if area == "ad"
                        else _ksc_documents(stream, known_groups.get(snap["id"], ()))
                    )
                    # Validate the complete JSON and gzip CRC before publishing any evidence from this snapshot.
                    staged = {}
                    for identity, doc, page in records:
                        fingerprint = _digest([owner, identity, doc])
                        if fingerprint in seen or fingerprint in staged:
                            continue
                        doc["key"] = fingerprint
                        doc["observed_at"] = snap["collected_at"]
                        doc["historical"] = not current
                        doc["related"] = " ".join(
                            filter(None, (snap["owner_name"], doc.get("related")))
                        )
                        doc["body"] += f" · Снимок #{snap['id']}"
                        doc["href"] = f"{prefix}{owner}/{page if current else 'snapshots'}"
                        staged[fingerprint] = doc
        except (OSError, EOFError, zlib.error, ijson.JSONError, UnicodeError):
            yield FileGap()
            continue
        seen.update(staged)
        yield from staged.values()


def _ad_archives(db, data_dir):
    yield from _archives(db, data_dir, "ad")


def _ksc_archives(db, data_dir):
    yield from _archives(db, data_dir, "ksc")


ARCHIVE_SOURCES = (
    Source(
        key="ad-objects",
        area="ad",
        label="Объекты каталога AD",
        tables=("ad_snapshot", "ad_domain"),
        loader=_ad_archives,
    ),
    Source(
        key="ksc-archive-objects",
        area="ksc",
        label="Объекты снимков KSC",
        tables=("ksc_snapshot", "ksc_server", "ksc_host", "ksc_policy_scope"),
        loader=_ksc_archives,
    ),
)
