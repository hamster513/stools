#!/usr/bin/env python3
"""Заменяет пользователей AD в восстановленной базе PostgreSQL STools.

Положите скрипт рядом с test_accounts_4000.xlsx. Без параметров он рассчитывает
количество замен. С --apply записывает их одной транзакцией. На хосте нужны
Python и Docker. Для --direct нужны psycopg, openpyxl и STOOLS_DATABASE_URL.
"""
import argparse
import hashlib
import io
import itertools
import json
import os
import re
import subprocess
import sys
import unicodedata
from collections import defaultdict
from decimal import Decimal
from functools import lru_cache
from pathlib import Path

DNS = "corp.maindomain.internal"
NETBIOS = "CORP"
UPN_SUFFIX = "maindomain.ru"
EMAIL_SUFFIX = "somemail.com"
BASE_DN = "DC=corp,DC=maindomain,DC=internal"
BATCH = 384


class Problem(Exception):
    """Message is safe to print without disclosing source values."""


def norm(value):
    return unicodedata.normalize("NFC", str(value or "").strip()).casefold()


@lru_cache(maxsize=4096)
def field(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def strings(data, *keys):
    for key in keys:
        value = data.get(key)
        if isinstance(value, list):
            value = next((v for v in value if isinstance(v, str) and v.strip()), None)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def json_pairs(items):
    result = dict(items)
    if len(result) != len(items):
        raise Problem("Повторяющийся ключ JSON. Изменения отменены.")
    return result


def unpack(text):
    return json.loads(text, parse_float=Decimal, object_pairs_hook=json_pairs)


def pack(obj):
    if isinstance(obj, Decimal):
        return str(obj)
    if isinstance(obj, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + pack(v) for k, v in obj.items()) + "}"
    if isinstance(obj, list):
        return "[" + ",".join(map(pack, obj)) + "]"
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


class Account:
    def __init__(self, first, last, login, email):
        self.first, self.last, self.login, self.email = first, last, login, email
        self.full = first + " " + last
        self.upn = login + "@" + UPN_SUFFIX
        self.key = DNS + "\\" + login.lower()
        self.cn = self.full + (" (" + login + ")" if login[-1].isdigit() else "")


def accounts_from_xlsx(stream):
    from openpyxl import load_workbook

    book = load_workbook(stream, read_only=True, data_only=False)
    try:
        rows = book["Учётные записи"].values
        titles = next(rows)
        cols = [titles.index(n) for n in ("Имя", "Фамилия", "Логин", "Электронная почта")]
        result, used = [], set()
        for line, row in enumerate(rows, 2):
            if all(x is None for x in row):
                continue
            first, last, login, email = [row[i] for i in cols]
            if not all(isinstance(x, str) and re.fullmatch(r"[A-Z][a-z]+", x) for x in (first, last)) or (
                login != first[0] + last or email != login + "@" + EMAIL_SUFFIX
                or len(login) > 20 or login.lower() in used
            ):
                raise Problem("Некорректная или повторная запись в Excel, строка %s." % line)
            result.append(Account(first, last, login, email))
            used.add(login.lower())
        if not result:
            raise Problem("В Excel нет учётных записей.")
        return result
    except (KeyError, IndexError, StopIteration, ValueError):
        raise Problem("Ожидается лист «Учётные записи» с колонками Имя, Фамилия, Логин, Электронная почта.") from None
    finally:
        book.close()


def extra_accounts(pool):
    # Use remaining first-initial/surname pairs before repeating with a numeric suffix.
    used = {p.login.lower() for p in pool}
    firsts = {}
    lasts = {}
    for p in pool:
        form = p.last.endswith("a")
        firsts.setdefault((form, p.first[0]), p.first)
        lasts.setdefault(p.last, form)
    for last, form in lasts.items():
        for (category, initial), first in firsts.items():
            login = initial + last
            if form == category and len(login) <= 20 and login.lower() not in used:
                used.add(login.lower())
                yield Account(first, last, login, login + "@" + EMAIL_SUFFIX)
    for suffix in itertools.count(2):
        tail = str(suffix)
        if len(tail) >= 20:
            raise Problem("Исчерпана длина логина AD.")
        for p in pool:
            login = p.login[:20-len(tail)] + tail
            if login.lower() not in used:
                used.add(login.lower())
                yield Account(p.first, p.last, login, login + "@" + EMAIL_SUFFIX)


# RFC 4514 separators can be escaped, including UTF-8 hexadecimal octets.
ESCAPE = r"\\(?:[0-9A-Fa-f]{2}|.)"
KEY = r"(?:[A-Za-z][A-Za-z0-9-]*|[0-9]+(?:\.[0-9]+)+)"
VAL = r'(?:"(?:\\.|[^"\\])*"|(?:' + ESCAPE + r'|[^\\,;+\r\n<>="\[\]])+)'
AVA = KEY + r"\s*=\s*" + VAL
DOMAIN_RDN = r"DC\s*=\s*[\w-]+"
DN_PATTERN = r"(?<![\w-])(?:(?:" + AVA + r")(?:\s*\+\s*" + AVA + r")*\s*,\s*)*" + DOMAIN_RDN + r"(?:\s*,\s*" + DOMAIN_RDN + r")*"
DN = re.compile(DN_PATTERN, re.I)
DN_START = re.compile(r"(?<![\w-])(?:CN|OU|DC|O|UID|C|L|ST)\s*=", re.I)
TOKEN = re.compile(r"[\w$@.-]+(?:[\\+'][\w$@.-]+)*", re.UNICODE)
RDN_SEP = re.compile(r'\\(?:[0-9A-Fa-f]{2}|.)|"(?:\\.|[^"\\])*"|([,+])')
HEX_ESCAPE = re.compile(r"(?:\\[0-9A-Fa-f]{2})+|\\(.)")


def unescape(value):
    def one(match):
        if match[1] is not None:
            return match[1]
        try:
            return bytes.fromhex(match[0].replace("\\", "")).decode("utf-8")
        except UnicodeError:
            return match[0].upper()
    return HEX_ESCAPE.sub(one, value.strip().strip('"'))


def parse_dn(value):
    parts, rdn, start = [], [], 0
    for m in itertools.chain((m for m in RDN_SEP.finditer(value) if m[1]), [None]):
        part = value[start:m.start() if m else len(value)].strip()
        attr, sep, val = part.partition("=")
        if not sep:
            return []
        rdn.append((attr.strip().upper(), val.strip()))
        if m is None or m[1] == ",":
            parts.append(rdn)
            rdn = []
        if m:
            start = m.end()
    return parts


def dn_key(parts):
    return tuple(tuple(sorted((a, norm(unescape(v))) for a, v in rdn)) for rdn in parts)


def dn_domain(parts):
    return ".".join(unescape(v) for rdn in parts for a, v in rdn if a == "DC")


def dn_cn(parts):
    return next((unescape(v) for rdn in parts[:1] for a, v in rdn if a == "CN"), "")


def canonical_path(dn):
    parts = parse_dn(dn)
    labels = [unescape(rdn[0][1]).replace("\\", "\\\\").replace("/", "\\/")
              for rdn in reversed(parts) if rdn and rdn[0][0] != "DC"]
    return "/".join([dn_domain(parts)] + labels)


def ou_alias(parts):
    return "OU-" + digest(dn_key(parts))[:20]


def bare(login):
    return login.rsplit("\\", 1)[-1].split("@", 1)[0]


class Person:
    def __init__(self, order):
        self.order = order
        self.sort_key = (9, "")
        self.sids = set()
        self.hint = ""
        self.account = None


SAM = ("sam", "samaccountname", "samaccount", "accountname", "username", "user", "login")
UPN = ("upn", "userprincipalname", "principalname")
MAIL = ("mail", "email", "emailaddress", "emailaddresses")
DISPLAY = ("displayname", "fullname", "cn", "name")
SID = ("sid", "objectsid", "usersid", "accountsid")
DN_KEYS = ("dn", "distinguishedname", "userdn", "objectdn")
DOM = ("domain", "dnsroot", "dnsdomain", "accountdomain", "userdomain", "domainname")
FIRST = {"givenname", "firstname", "forename"}
LAST = {"sn", "surname", "lastname", "familyname"}
GROUP_KINDS = {"computer", "group", "organizationalunit", "grouppolicycontainer", "domain", "domaindns"}
USER_KINDS = {"user", "person", "inetorgperson", "organizationalperson", "account"}


class Directory:
    def __init__(self):
        self.domains = {DNS: DNS, NETBIOS.lower(): DNS}
        self.by = defaultdict(set)
        self.people = []
        self.ids = {}
        self.domain_ids = {}
        self.snapshot_domains = {}
        self.group_sids = set()
        self.scopes = set()
        self.replacements = defaultdict(set)
        self.phase = "discover"
        self.phrases = {}
        self.references = set()
        self.external_text = False
        self.reference_words = set()

    def domain(self, d):
        key = norm(d).rstrip(".")
        return self.domains.get(key, key)

    def add_domain(self, dns, short=""):
        dns = norm(dns).rstrip(".")
        if not dns:
            return
        self.domains[dns] = dns
        for alias in {norm(short), dns.split(".", 1)[0]} - {""}:
            previous = self.domains.get(alias, dns)
            self.domains[alias] = dns if previous == dns else alias

    def new(self):
        p = Person(len(self.people))
        self.people.append(p)
        return p

    def unique(self, kind, key, *, strict=False):
        matches = self.by.get((kind, key), ())
        if len(matches) == 1:
            return next(iter(matches))
        if strict and len(matches) > 1:
            raise Problem("Неоднозначная ссылка на пользователя без достаточного SID или домена.")
        return None

    def bind(self, p, kind, key):
        if key:
            self.by[kind, key].add(p)

    def identity(self, data, domain="", anchor=None, *, create=False):
        d = {field(k): v for k, v in data.items()}
        sid = norm(strings(d, *SID))
        sam = strings(d, *SAM)
        namekey = strings(d, "namekey")
        upn, email = strings(d, *UPN), strings(d, *MAIL)
        distinguished = strings(d, *DN_KEYS)
        parts = parse_dn(distinguished) if distinguished else []
        raw_domain = strings(d, *DOM) or domain
        if not sam:
            sam = namekey or upn
        if not upn and "@" in sam and "\\" not in sam:
            upn = sam
        prefix = sam.rpartition("\\")[0] or namekey.rpartition("\\")[0]
        realm = self.domain(prefix or raw_domain or dn_domain(parts) or upn.partition("@")[2])
        login = norm(bare(sam))
        qkey = (realm, login) if realm and login else None
        dk = dn_key(parts) if parts else None
        keys = [("sid", sid), ("dn", dk), ("qualified", qkey), ("upn", norm(upn)), ("mail", norm(email))]
        p = anchor
        if not p:
            for k, key in keys:
                if key:
                    candidate = self.unique(k, key, strict=not sid and k in {"dn", "qualified"})
                    if candidate and (not sid or not candidate.sids or sid in candidate.sids):
                        p = candidate
                        break
        if not p and dk and not sid and not login:
            cn = norm(dn_cn(parts))
            p = self.unique("qualified", (realm, cn)) or self.unique("realm_display", (realm, cn))
        if not p and login and " " in login and not sid:
            p = self.unique("realm_display", (realm, login)) if realm else self.unique("display", login)
        if not p and login and not realm and not sid:
            p = self.unique("login", login, strict=True)
        if not p and (sid in self.group_sids or (sid.startswith("s-1-") and not sid.startswith("s-1-5-21-"))):
            return None
        if not p and create and (sid or login or upn or email or dk):
            p = self.new()
        if not p or self.phase != "discover":
            return p
        if dn_domain(parts):
            self.add_domain(dn_domain(parts))
        elif realm and "." in realm and (raw_domain or prefix):
            self.add_domain(realm)
        if sid:
            p.sids.add(sid)
        for priority, (k, key) in enumerate(keys):
            self.bind(p, k, key)
            if key:
                p.sort_key = min(p.sort_key, (priority, str(key)))
        if login:
            p.sort_key = min(p.sort_key, (6, login))
        self.bind(p, "login", login)
        display = norm(strings(d, *DISPLAY))
        self.bind(p, "display", display)
        if realm and display:
            self.bind(p, "realm_display", (realm, display))
        if realm == DNS and login and (not upn or norm(upn) == login + "@" + UPN_SUFFIX):
            p.hint = login
        if not login and norm(dn_domain(parts)) == DNS:
            cn = re.fullmatch(r"([A-Za-z]+) ([A-Za-z]+)(?: \(([A-Za-z0-9]+)\))?", dn_cn(parts))
            if cn:
                p.hint = norm(cn[3] or cn[1][0] + cn[2])
        # Keep role information: an old UPN and mail can contain exactly the same string.
        for raw, role in ((bare(sam), "login"), (upn, "upn"), (email, "email"),
                          (strings(d, *DISPLAY), "full"), (dn_cn(parts), "full")):
            if raw:
                self.replacements[norm(raw)].add((p, role))
        return p

    def assign(self, pool):
        # Pin records already anonymised, including additional accounts from a previous run.
        hints = {p.hint for p in self.people if p.hint}
        catalog = {a.login.lower(): a for a in pool}
        first_by_group = {}
        by_family = {}
        for account in pool:
            first_by_group.setdefault((account.last.endswith("a"), account.first[0].lower()), account.first)
            by_family[norm(account.last)] = account.last
        for hint in hints - catalog.keys():
            last = by_family.get(hint[1:])
            if last and (last.endswith("a"), hint[0]) in first_by_group:
                login = hint[0].upper() + last
                catalog[hint] = Account(first_by_group[last.endswith("a"), hint[0]], last, login, login+"@"+EMAIL_SUFFIX)
            elif re.search(r"\d+$", hint):
                # Numeric suffixes use workbook rows and the same 20-character sAM maximum.
                match = re.fullmatch(r"(.+?)(\d+)", hint)
                if not match:
                    continue
                base, tail = match.groups()
                source = next((a for a in pool if a.login[:20-len(tail)].lower() == base), None)
                if source:
                    login = source.login[:20-len(tail)] + tail
                    catalog[hint] = Account(source.first, source.last, login, login+"@"+EMAIL_SUFFIX)
        anchored = set(self.ids.values())
        self.people.sort(key=lambda p: (0, p.order) if p in anchored else (1, p.sort_key))
        reserved = set()
        for p in self.people:
            if p.hint in catalog and p.hint not in reserved:
                reserved.add(p.hint)
                p.account = catalog[p.hint]
        stream = itertools.chain(pool, extra_accounts(pool))
        for p in self.people:
            if p.account is None:
                p.account = next(a for a in stream if a.login.lower() not in reserved)
                reserved.add(p.account.login.lower())
        self.phase = "write"
        starts = defaultdict(set)
        for text in self.replacements:
            m = TOKEN.match(text)
            if m and m.end() != len(text):
                starts[m[0]].add(text)
        self.reference_words = (set(starts) | set(self.domains) | REFERENCE_FIELDS |
                                {key[0] for kind, key in self.by if kind == "qualified"})
        self.phrases = {k: re.compile("(?:" + "|".join(re.escape(s) for s in sorted(group, key=len, reverse=True))
                                     + r")(?![\w@-]|\.[\w-])", re.I) for k, group in starts.items()}

    def reference_candidate(self, value, document=False):
        if "@" in value or ("=" in value and DN_START.search(value)):
            return True
        lowered = norm(value)
        if "/home/" in lowered or "/users/" in lowered or (document and "\\u" in lowered):
            return True
        if not self.reference_words.isdisjoint(REFERENCE_WORD.findall(lowered)):
            return True
        return document and ("_" in value or "-" in value) and any(
            field(k) in REFERENCE_FIELDS for k in JSON_KEY.findall(value))

    def alias(self, word, kind="", realm=""):
        if (self.external_text and kind not in REFERENCE_FIELDS and
                not any(c in word for c in ("@", "\\", " "))):
            return None
        key = norm(word)
        variants = self.replacements.get(key)
        if not variants:
            return None
        people = {p for p, _ in variants}
        if realm and len(people) > 1:
            p = self.unique("qualified", (self.domain(realm), key))
            if p and p in people:
                people = {p}
        if len(people) != 1:
            return None
        p = next(iter(people))
        roles = {r for owner, r in variants if owner is p}
        role = ("email" if kind in MAIL else "upn" if kind in UPN else
                "login" if "login" in roles else "upn" if "upn" in roles else
                "email" if "email" in roles else "full")
        return getattr(p.account, role)

    def dn(self, text, person=None):
        parts = parse_dn(text)
        root = norm(dn_domain(parts))
        if not parts or not root:
            return text
        if self.external_text and person is None and not self.unique("dn", dn_key(parts)):
            # Public text (particularly URLs) can contain dc=... without referring to AD.
            if self.domains.get(root) != root or ("." not in root and len(parts) == 1):
                return text
        p = None if person is False else (person or self.unique("dn", dn_key(parts), strict=True))
        if not p and person is not False:
            leaf = norm(dn_cn(parts))
            realm = self.domain(dn_domain(parts))
            p = self.unique("qualified", (realm, leaf)) or self.unique("realm_display", (realm, leaf))
        target = norm(dn_domain(parts)) == DNS
        new = []
        for pos, rdn in enumerate(parts):
            if all(a == "DC" for a, _ in rdn) and all(all(a == "DC" for a, _ in tail) for tail in parts[pos:]):
                break
            attributes = []
            for attr, raw in rdn:
                if attr == "OU" and not (target and re.fullmatch(r"OU-[0-9a-f]{20}", raw)):
                    raw = ou_alias(parts[pos:])
                if attr in {"CN", "UID"} and pos == 0 and p:
                    raw = p.account.cn if attr == "CN" else p.account.login
                attributes.append(attr + "=" + raw)
            new.append("+".join(attributes))
        return ",".join(new + [BASE_DN])

    def word(self, text, kind, realm):
        if "\\" in text and "users\\" in text.lower():
            # KSC software inventory can store the login inside a Windows profile path.
            segments = text.split("\\")
            for i in range(1, len(segments)):
                if norm(segments[i - 1]) == "users":
                    login = norm(segments[i])
                    person = self.unique("qualified", (self.domain(realm), login)) or self.unique("login", login)
                    if person:
                        segments[i] = person.account.login
            text = "\\".join(segments)
        if "\\" in text:
            domain, login = text.split("\\", 1)
            p = self.unique("qualified", (self.domain(domain), norm(login)), strict=True)
            if p:
                return (DNS if "." in domain else NETBIOS) + "\\" + p.account.login
            if norm(domain) in self.domains:
                return (DNS if "." in domain else NETBIOS) + "\\" + login
        replaced = self.alias(text, kind, realm)
        if replaced is not None:
            return replaced
        # The same host label in two DNS zones identifies two different hosts.
        if "." in text and norm(text) in self.domains:
            return DNS
        return text

    def text(self, value, kind="", realm=""):
        if self.phase == "write" and len(value) <= 256:
            return self.short_text(value, kind, realm, self.external_text)
        return self.rewrite_text(value, kind, realm)

    @lru_cache(maxsize=32768)
    def short_text(self, value, kind, realm, external):
        # The assigned directory is immutable during the write pass.
        return self.rewrite_text(value, kind, realm)

    @lru_cache(maxsize=2048)
    def short_json(self, raw, section, realm, external):
        if external and not self.reference_candidate(raw, document=True):
            return raw
        original = json_value(raw, declared=True)
        value = visit(self, original, section, realm)
        return raw if value == original else pack(value)

    def rewrite_text(self, value, kind, realm):
        if not value or value.startswith("enc:"):
            return value
        if self.external_text and kind not in REFERENCE_FIELDS and not self.reference_candidate(value):
            return value
        if "/home/" in value.lower() or "/users/" in value.lower():
            def profile(match):
                login = norm(match[2])
                person = self.unique("qualified", (self.domain(realm), login)) or self.unique("login", login)
                return match[1] + person.account.login if person else match[0]
            value = HOME_LOGIN.sub(profile, value)
        if TOKEN.fullmatch(value) and not value.endswith("."):
            return self.word(value, kind, realm)
        # DNs, qualified logins, and whole names take precedence over their component tokens.
        if DN_START.search(value):
            pieces, start = [], 0
            for match in DN.finditer(value):
                pieces += [self.plain(value[start:match.start()], kind, realm), self.dn(match[0])]
                start = match.end()
            if start:
                return "".join(pieces) + self.plain(value[start:], kind, realm)
        return self.plain(value, kind, realm)

    def plain(self, text, kind, realm):
        exact = self.alias(text, kind, realm)
        if exact is not None:
            return exact
        pieces, pos = [], 0
        while True:
            m = TOKEN.search(text, pos)
            if not m:
                return "".join(pieces) + text[pos:]
            pattern = self.phrases.get(norm(m[0]))
            phrase = pattern.match(text, m.start()) if pattern else None
            token = phrase or m
            word = token[0]
            # A final period often terminates a sentence, rather than a DNS name.
            core = word.rstrip(".") or word
            pieces.extend((text[pos:token.start()], self.word(core, kind, realm), word[len(core):]))
            pos = token.end()


PROTECTED_TABLES = {"app_user", "session", "oidc_login_state", "access_role", "access_role_level",
                    "access_group", "access_membership", "alembic_version"}
CREDENTIAL = re.compile(r"(password|cpassword|passwd|secret|encrypted|apikey|privatekey|accesstoken|refreshtoken|credential|tokenhash)")
OPAQUE = {"source", "scope", "type", "class", "objectclass", "action", "status", "severity",
          "severityoriginal", "state", "kind", "memberkind", "protocol", "right", "mode",
          "format", "version", "check", "key", "guid", "objectguid", "cveid", "sid", "objectsid",
          "usersid", "membersid", "identitysid", "groupsid", "sidhistory", "spnflags",
          "generation", "algorithm", "sha256", "sha1", "md5", "provider", "token", "grouppath", "groupname",
          "policyname", "gponame", "membertype", "productid", "vendorkey", "productkey",
          "samlcertificate", "cacertificate", "usnchanged"}
HOST_FIELDS = {"host", "hostname", "fqdn", "dnshostname", "computername", "srchost", "dsthost",
               "hostfqdn", "hostid", "ip", "srcip", "dstip", "ipaddress"}
HOST_TABLES = {"asset", "asset_observation", "ksc_host", "vm_host"}
# STools stores fixed vocabulary in these columns. Values can spell real logins.
SQL_CODES = frozenset("""
    action analyzer_version area artifact_kind assessment attack_version auth_source av_class body_type
    check code criticality cve_id cvss_source cvss_version direction exploitdb_type field format
    from_status generation ghsa_id group_gid group_sid id in_ad input_kind key_kind kind last_mode
    layer level mapping_type member_kind member_type method mode module msf_rank name_scheme_coverage
    object_type object_uuid origin os_family parse_status parser_version placement polarity
    prepared_target protection protocol query_id replaced_version run_time scan_status scope severity
    severity_original shape source source_type stage state status technique_id theme to_status
    trivy_severity type v2_ac v2_au v2_av v3_av v3_pr v3_ui verdict version version_num via
    weekdays window_from window_to zone_source
""".split())
TABLE_CODES = {
    "network_zone_rule": {"match"},
    "vm_host_sbom_scan": {"claim", "target"},
    "vm_ref_state": {"name"}, "vm_ref_sync_state": {"name"},
    "vm_trend_publication": {"processing"},
}
NONUSER_NAMES = frozenset(SAM + DISPLAY)
USER_FIELDS = frozenset(SAM + UPN + MAIL + DISPLAY + DOM + DN_KEYS) | FIRST | LAST
PROTECTED_KEYS = set(SAM + MAIL + UPN + DISPLAY + SID + DOM + DN_KEYS) | FIRST | LAST | OPAQUE | {
    "manager", "managername", "member", "members", "memberof", "owner", "users", "groups",
    "policies", "gpLink".lower(), "local", "group", "objects", "domainid", "namekey", "data",
    "permissions", "rules", "description", "enabled", "active", "hosts", "ou", "ouname",
}
PERSON_SECTIONS = {"user", "users", "owner", "hostuser", "account", "accounts", "principaluser"}
USER_LINKS = {"userdn", "userprincipalname", "upn", "lastloggedonuser", "lastloggedinuser", "userlogin"}
PERSON_REF = USER_LINKS | {"username", "userlogin", "principalname", "accountname", "manager", "managerdn",
              "managedby", "userdn", "userprincipalname", "lastloggedonuser", "lastloggedinuser"}


# Public advisories and catalogue records can use a login as an ordinary word.
# Directory-shaped fields, known full names and explicit references are still rewritten.
DIRECTORY_TABLES = {"ad_domain", "ad_snapshot", "ad_finding", "ad_ca_data", "asset_user",
                    "asset_user_observation", "asset_user_host", "asset_user_group", "asset_group_member",
                    "asset_group_gpo", "ksc_host", "siem_logon", "vm_host_group"}
CODE_JSON = {field(col) for col in SQL_CODES} - {"id"}
REFERENCE_FIELDS = set(SAM + UPN + MAIL + DN_KEYS + SID + DOM) | PERSON_REF | FIRST | LAST | {
    "managername", "managerdisplayname", "owner", "users", "accounts", "objectclass", "memberof",
    "member", "members", "cls", "domainid", "namekey", "principal", "attributes", "properties",
    "person", "userdisplayname", "hostuser", "principaluser", "actoruser", "accountlogin",
    "subjectuser", "targetuser", "actorlogin", "identity", "membername", "memo", "note", "notes", "comment",
}
REFERENCE_WORD = re.compile(r"[\w$@.\x27+-]+")
JSON_KEY = re.compile(r'"([^"\\]+)"\s*:')
HOME_LOGIN = re.compile(r'(/(?:home|Users)/)([\w.$@+-]+)', re.I)


def entity_kind(d, section):
    types = d.get("objectclass", d.get("class", d.get("cls", d.get("kind", d.get("type", "")))))
    labels = {norm(t) for t in types} if isinstance(types, list) else {norm(types)}
    if d.get("local") is True or d.get("islocal") is True or d.get("internal") is True or strings(d, "namekey").lower().startswith("local:"):
        return "local"
    if (d.get("group") is True or labels & GROUP_KINDS or section in {"groups", "computers", "policies", "group"}
        or strings(d, "sam", "samaccountname").endswith("$")):
        return "other"
    directory_signature = strings(d, *SID, *DN_KEYS, *DOM, *UPN, "sam", "samaccountname")
    if labels & USER_KINDS or (section in PERSON_SECTIONS and directory_signature) or strings(d, *UPN):
        return "user"
    if strings(d, *SAM) and (strings(d, *SID, *DOM, *DN_KEYS) or (strings(d, "sam", "samaccountname") and "displayname" in d)):
        return "user"
    return ""


def ref_facts(value, domain):
    if DN.fullmatch(value):
        return {"dn": value, "domain": dn_domain(parse_dn(value)) or domain}
    if "@" in value:
        return {"upn": value, "domain": domain}
    return {"sam": value, "domain": domain}


def ref_value(directory, value, p, kind="", realm=""):
    if not p:
        return directory.text(value, kind, realm)
    if DN.fullmatch(value):
        return directory.dn(value, p)
    if "\\" in value:
        prefix = value.partition("\\")[0]
        return (DNS if "." in prefix else NETBIOS) + "\\" + p.account.login
    if "@" in value:
        return p.account.email if kind in MAIL else p.account.upn
    return p.account.full if kind in DISPLAY or kind == "managername" else p.account.login


def json_value(value, declared=False):
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            return unpack(value)
        except json.JSONDecodeError:
            if declared:
                raise Problem("Некорректный JSON в структурированном столбце.") from None
    return value


def visit(directory, value, section="", domain="", anchor=None, *, add_contacts=False):
    discover = directory.phase == "discover"
    if isinstance(value, list):
        return [visit(directory, item, section, domain) for item in value]
    if not isinstance(value, dict):
        if not isinstance(value, str):
            return value
        if discover:
            if value and section in USER_LINKS:
                directory.references.add((value, domain, ""))
            return value
        if section in PERSON_REF and value:
            p = directory.identity(ref_facts(value, domain))
            return ref_value(directory, value, p, section, domain)
        return directory.text(value, section, domain)

    d = {field(k): v for k, v in value.items()}
    attrs_key = next((k for k in ("attributes", "properties") if isinstance(d.get(k), dict) and
                      (strings(d, *DN_KEYS, *SID) or any(field(a) == "objectclass" for a in d[k]))), None)
    facts = {**d, **{field(k): v for k, v in d[attrs_key].items()}} if attrs_key else d
    old_dn = strings(facts, *DN_KEYS)
    parts = parse_dn(old_dn) if old_dn else []
    domain = strings(facts, *DOM) or dn_domain(parts) or domain
    kind = entity_kind(facts, section)
    if not anchor and norm(strings(facts, *SID)) in directory.group_sids:
        kind = "other"
    person = anchor
    if kind == "local" or norm(d.get("type")) == "parambinary":
        return value
    if kind == "user" or anchor:
        person = directory.identity(facts, domain, anchor, create=discover)
    manager = strings(d, "manager", "managerdn", "managedby")
    boss = None
    if manager:
        facts = ref_facts(manager, domain)
        facts["displayName"] = strings(d, "managername", "managerdisplayname")
        if discover:
            directory.references.add((manager, domain, facts["displayName"]))
        else:
            boss = directory.identity(facts, domain)
    is_ou = bool(parts and any(a == "OU" for a, _ in parts[0]))
    result = {}
    for key, item in value.items():
        k = field(key)
        if (CREDENTIAL.search(k) or k in OPAQUE or k.endswith("sid") or k.endswith("guid")
                or (k in HOST_FIELDS or k in CODE_JSON) and isinstance(item, str)):
            new = item
        elif person and k in USER_FIELDS and k != "emailaddresses" and isinstance(item, list) and not discover:
            if k in DN_KEYS:
                new = [directory.dn(entry, person) if isinstance(entry, str) else entry for entry in item]
            else:
                role = ("login" if k in SAM else "upn" if k in UPN else "email" if k in MAIL else
                        "first" if k in FIRST else "last" if k in LAST else "cn" if k == "cn" else "full")
                replacement = DNS if k in DOM else getattr(person.account, role)
                new = [replacement if isinstance(entry, str) else entry for entry in item]
                if not new and k in UPN + MAIL:
                    new = [replacement]
        elif isinstance(item, (list, dict)):
            if person and k in {"proxyaddresses", "othermailbox", "emailaddresses"} and isinstance(item, list) and not discover:
                new = []
                for entry in item:
                    if isinstance(entry, str) and (":" not in entry or entry.lower().startswith("smtp:")):
                        prefix = entry.split(":", 1)[0] + ":" if ":" in entry else ""
                        new.append(prefix + person.account.email)
                    else:
                        new.append(visit(directory, entry, k, domain))
            else:
                new = visit(directory, item, k, domain, person if k == attrs_key else None)
        elif discover:
            if not person and kind != "other" and k in USER_LINKS and isinstance(item, str) and item:
                directory.references.add((item, domain, ""))
            new = item
        elif person and k in SAM:
            new = person.account.login
        elif person and k in UPN:
            new = person.account.upn
        elif person and k in MAIL:
            new = person.account.email
        elif person and k in FIRST:
            new = person.account.first
        elif person and k in LAST:
            new = person.account.last
        elif person and k in DISPLAY:
            new = person.account.cn if k == "cn" else person.account.full
        elif person and k == "namekey":
            new = person.account.key
        elif person and k in DN_KEYS and isinstance(item, str) and item:
            new = directory.dn(item, person)
        elif k in {"manager", "managerdn", "managedby"} and boss and isinstance(item, str):
            new = ref_value(directory, item, boss, k, domain)
        elif k in {"managername", "managerdisplayname"} and boss:
            new = boss.account.full
        elif k in DOM and (person or norm(item) in directory.domains):
            new = DNS
        elif k in {"netbios", "netbiosname", "flatname"} and norm(item) in directory.domains:
            new = NETBIOS
        elif k == "canonicalname" and old_dn and isinstance(item, str):
            new = canonical_path(directory.dn(old_dn, False if kind == "other" else person))
        elif k in {"ou", "ouname"} and old_dn and isinstance(item, str):
            new = next((unescape(v) for rdn in parse_dn(directory.dn(old_dn, person))
                        for a, v in rdn if a == "OU"), item)
        elif is_ou and k in {"name", "displayname"}:
            new = unescape(parse_dn(directory.dn(old_dn))[0][0][1])
        elif kind == "other" and k in DN_KEYS and isinstance(item, str):
            new = directory.dn(item, False)
        elif kind == "other" and k in NONUSER_NAMES:
            new = item
        elif isinstance(item, str):
            new = visit(directory, item, k, domain)
        else:
            new = item
        name = key
        if not discover and k not in PROTECTED_KEYS and not CREDENTIAL.search(k):
            if any(s in key for s in ("@", "\\\\", "=")) or section in {"byuser", "users", "bylogin", "accounts", "principals"}:
                name = directory.text(key, realm=domain)
        if name in result:
            raise Problem("После замены совпадают ключи JSON. Изменения отменены.")
        result[name] = new
    if not discover and person and not attrs_key and (add_contacts or kind == "user" or section == "attributes"):
        if not set(d).intersection(UPN):
            result["upn" if add_contacts or section in PERSON_SECTIONS else "userPrincipalName"] = person.account.upn
        if not set(d).intersection(MAIL):
            result["mail"] = person.account.email
    return result


# Use PostgreSQL's catalog, including custom tables/partitions and text/JSON arrays.
# Never read extension internals, table data from other databases, credential columns or files.
CATALOG_SQL = """
SELECT n.nspname, c.relname, a.attname, t.typname,
       COALESCE(e.typname,''), t.typcategory
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
JOIN pg_catalog.pg_type t ON t.oid=a.atttypid
LEFT JOIN pg_catalog.pg_type e ON e.oid=t.typelem
WHERE c.relkind='r' AND c.relpersistence <> 't'
  AND n.nspname NOT IN ('information_schema','pg_catalog') AND n.nspname NOT LIKE 'pg\\_%'
  AND a.attnum>0 AND NOT a.attisdropped AND a.attgenerated=''
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
      WHERE d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e')
ORDER BY n.nspname, c.relname, a.attnum
"""
SCALAR = {"text", "varchar", "bpchar", "citext", "name", "xml", "jsonb", "json"}
IDS = {"id", "domain_id", "snapshot_id", "user_id", "merged_into", "local", "host_asset_id",
       "member_local", "member_system"}
DISCOVERY = {"ad_snapshot", "ad_finding", "asset_observation", "ksc_host", "asset_group_member",
             "siem_logon", "asset_user_observation", "ad_ca_data", "vm_host_group"}


def table_catalog(db):
    tables = {}
    for schema, table, name, typ, elem, cat in db.execute(CATALOG_SQL):
        if schema == "public" and table in PROTECTED_TABLES:
            continue
        cols = tables.setdefault((schema, table), {})
        if not CREDENTIAL.search(field(name)) and (typ in SCALAR or elem in SCALAR
                                                   or name in IDS or cat == "S"):
            cols[name] = (typ, elem)
    return {t: c for t, c in tables.items() if any(n not in IDS for n in c)}


def storage_limits(db):
    # Character limits are in characters, including for non-ASCII DNs (atttypmod includes a 4-byte header).
    limits, sizes = defaultdict(dict), {}
    query = """SELECT n.nspname, c.relname, c.reltuples, a.attname, a.atttypmod-4
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
          AND a.atttypid IN ('varchar'::regtype,'bpchar'::regtype) AND a.atttypmod>=4
        WHERE c.relkind='r' AND c.relpersistence<>'t' AND n.nspname NOT IN ('information_schema','pg_catalog')
          AND n.nspname NOT LIKE 'pg\\_%'"""
    for schema, name, estimate, column, width in db.execute(query):
        table = (schema, name)
        sizes[table] = estimate
        if column:
            limits[table][column] = width
    return limits, sizes


def rows(db, table, cols, selected=None, order=None, locations=False):
    from psycopg import sql

    names = [k for k in (selected if selected is not None else cols) if k in cols]
    if not names:
        return
    fields = [sql.Identifier(k) for k in names]
    if locations:
        fields.insert(0, sql.SQL("ctid::text"))
    query = sql.SQL("SELECT {} FROM ONLY {}").format(sql.SQL(",").join(fields), sql.Identifier(*table))
    if order and order in cols:
        query += sql.SQL(" ORDER BY {}").format(sql.Identifier(order))
    with db.cursor(name="ad_rewrite_scan") as cur:
        cur.itersize = BATCH
        cur.execute(query)
        for record in cur:
            if locations:
                yield record[0], dict(zip(names, record[1:]))
            else:
                yield dict(zip(names, record))


def setup_directory(db, tables):
    directory = Directory()
    def source(name, fields, order=None):
        t = ("public", name)
        return rows(db, t, tables[t], fields, order) if t in tables else ()
    for d in source("ad_domain", ["id", "dns_root", "netbios", "dn"]):
        name = d.get("dns_root") or dn_domain(parse_dn(d.get("dn") or "")) or d.get("netbios", "")
        directory.add_domain(name, d.get("netbios", ""))
        directory.domain_ids[d["id"]] = name
    directory.group_sids.update(norm(r["sid"]) for r in source("asset_group", ["sid"]) if r.get("sid"))
    for r in source("ad_snapshot", ["id", "domain_id"]):
        directory.snapshot_domains[r["id"]] = directory.domain_ids.get(r.get("domain_id"), "")

    users = {r["id"]: r for r in source("asset_user", ["id", "sid", "sam", "upn", "domain", "display_name",
                                                        "local", "name_key", "merged_into"], "id")}
    roots = {}
    for uid, row in users.items():
        path, target = set(), uid
        while target not in roots and users[target].get("merged_into") is not None:
            if target in path or users[target]["merged_into"] not in users:
                raise Problem("Некорректная цепочка merged_into в asset_user.")
            path.add(target)
            target = users[target]["merged_into"]
        root = roots.get(target, target)
        for member in path | {uid, target}:
            roots[member] = root
    for uid in sorted(set(roots.values())):
        row = users[uid]
        if row.get("local"):
            continue
        existing = directory.unique("sid", norm(row.get("sid"))) if row.get("sid") else None
        p = directory.identity(row, anchor=existing or directory.new())
        directory.ids[uid] = p
    for uid, row in users.items():
        if row.get("local") or roots[uid] not in directory.ids:
            continue
        p = directory.ids[roots[uid]]
        directory.ids[uid] = directory.identity(row, anchor=p)
        if row.get("domain"):
            directory.add_domain(directory.domain(row["domain"]))
    for obs in source("asset_user_observation", ["user_id", "data"]):
        anchor = directory.ids.get(obs.get("user_id"))
        data = json_value(obs.get("data"))
        if anchor and isinstance(data, dict):
            directory.identity(data, anchor=anchor)
    # Resolve the asset anchors and all their historical aliases before weaker standalone records.
    for table in ("asset_user_observation", "siem_logon", "asset_group_member", "ksc_host",
                  "asset_observation", "ad_snapshot", "ad_finding", "ad_ca_data", "vm_host_group"):
        t = ("public", table)
        if t not in tables:
            continue
        print("Поиск ссылок: public." + table, flush=True)
        allowed = {
            "asset_user_observation": ("user_id", "source", "data"),
            "siem_logon": ("user_id", "user", "domain", "scope"),
            "asset_group_member": ("user_id", "source", "member_kind", "member_name", "member_sid", "member_domain"),
            "ksc_host": ("extra_json", "domain"),
            "asset_observation": ("extra", "domain"),
            "vm_host_group": ("member_name", "member_sid", "member_domain", "member_type", "member_local", "member_system"),
        }.get(table)
        for row in rows(db, t, tables[t], allowed):
            if row.get("scope") and table == "siem_logon":
                directory.scopes.add(row["scope"])
            transform_row(directory, table, row, tables[t])
    return directory


def discover_additional(db, tables, directory):
    """Find AD-shaped records in other schemas, exports inside SQL, JSON arrays and legacy text JSON."""
    from psycopg import sql

    # No assumptions about the old domain, name or login. This predicate identifies field names.
    marker = r'"(sam|sAMAccountName|upn|userPrincipalName|distinguishedName|objectClass|user_?dn|manager_?dn|(user_?)?domain|object_?sid|name_?key|last_?logged_?(in|on)_?user|user_?login)"[[:space:]]*:'
    for table, cols in tables.items():
        if table[0] == "public" and (table[1] in DISCOVERY or table[1] in {"ad_domain", "asset_user", "app_setting"}
                                      or table[1].endswith("_connection")):
            continue
        keys = {field(k) for k in cols}
        typed = bool(keys & set(SAM + UPN) and
                     keys & set(SID + DOM + DN_KEYS + DISPLAY))
        blobs = [k for k, (typ, elem) in cols.items() if typ in {"jsonb", "json"} or elem in {"json", "jsonb"}
                 or (typ in SCALAR and (k.endswith("_json") or k in {"data", "payload", "details", "extra", "metadata"}))]
        if not typed and not blobs:
            continue
        print("Поиск ссылок: " + ".".join(table), flush=True)
        if typed:
            for row in rows(db, table, cols):
                normalized = dict(row)
                for k in blobs:
                    normalized[k] = json_value(row[k], k.endswith("_json"))
                visit(directory, normalized)
            continue
        names = unique_order(blobs + [k for k in ("domain", "domain_id", "snapshot_id") if k in cols])
        statement = sql.SQL("SELECT {} FROM ONLY {} WHERE {}").format(
            sql.SQL(",").join(map(sql.Identifier, names)), sql.Identifier(*table),
            sql.SQL(" OR ").join(sql.SQL("{}::text ~* %s").format(sql.Identifier(k)) for k in blobs))
        with db.cursor(name="ad_rewrite_metadata") as cursor:
            cursor.itersize = BATCH
            cursor.execute(statement, [marker] * len(blobs))
            for record in cursor:
                row = dict(zip(names, record))
                domain = row.get("domain") or directory.domain_ids.get(row.get("domain_id"), "")
                for k in blobs:
                    data = json_value(row[k], k.endswith("_json"))
                    if isinstance(data, (dict, list)):
                        visit(directory, data, field(k), domain)
    for value, realm, name in sorted(directory.references):
        facts = ref_facts(value, realm)
        facts["displayName"] = name
        directory.identity(facts, realm, create=True)


def unique_order(items):
    return list(dict.fromkeys(items))


@lru_cache(maxsize=1024)
def identity_columns(names):
    signals = set(SAM + UPN + SID) | {"objectclass", "class", "cls", "kind", "type"}
    return any(field(n) in signals for n in names)


def source_person(directory, table, row):
    if table == "asset_user":
        return directory.ids.get(row.get("id"))
    person = directory.ids.get(row.get("user_id")) if table in {"asset_user_observation", "asset_group_member", "siem_logon"} else None
    create = directory.phase == "discover"
    if table == "siem_logon" and row.get("user"):
        if not person and (row.get("user_id") is not None or bare(row["user"]).endswith("$")):
            return None
        return directory.identity(row, anchor=person, create=create)
    if (table == "asset_group_member" and row.get("member_kind") == "user" or
        table == "vm_host_group" and row.get("member_type") == "account" and
        not (row.get("member_local") or row.get("member_system"))):
        if row.get("user_id") is not None and person is None:
            return None
        name = row.get("member_name") or ""
        # VM imports host-local members into Assets without carrying the member_local flag.
        # A bare name in such a group is not evidence of an AD identity.
        from_vm = table == "vm_host_group" or row.get("source") == "vm"
        if (from_vm and person is None and not (row.get("member_sid") or row.get("member_domain"))
                and "\\" not in name and "@" not in name and not DN.fullmatch(name)):
            return None
        return directory.identity({"sam": name, "sid": row.get("member_sid"),
                                   "domain": row.get("member_domain")}, anchor=person, create=create)
    if table == "ad_finding":
        return directory.unique("sid", norm(row.get("identity_sid")))
    if (person is None and not table.endswith("_connection") and table not in {"asset_user_observation", "asset_group"}
            and identity_columns(tuple(row))):
        d = {field(k): v for k, v in row.items()}
        if entity_kind(d, "") == "user":
            return directory.identity(row, create=create)
    return person


def transform_row(directory, table, row, cols):
    discovery = directory.phase == "discover"
    directory.external_text = not discovery and table not in DIRECTORY_TABLES
    if table == "asset_user" and row.get("local") or (
        table in {"asset_user_observation", "siem_logon", "asset_group_member"}
        and row.get("user_id") is not None and row["user_id"] not in directory.ids
    ):
        return {}
    p = source_person(directory, table, row)
    realm = strings(row, "member_domain", "domain") or directory.domain_ids.get(row.get("domain_id"), "") or directory.snapshot_domains.get(row.get("snapshot_id"), "")
    if table == "ad_snapshot":
        realm = directory.snapshot_domains.get(row.get("id"), realm)
    result = {}
    for col, original in row.items():
        k = field(col)
        if original is None and not (p and k in USER_FIELDS):
            continue
        if (col in IDS or k in OPAQUE or col in SQL_CODES or col in TABLE_CODES.get(table, ())
                or k.endswith(("sid", "guid", "uuid", "hash", "sha256")) or CREDENTIAL.search(k)):
            continue
        if table.endswith("_connection") and col != "base_dn" or (
            table == "app_setting" and (col != "value_json" or str(row.get("key","")).startswith(("oidc", "auth.", "llm.", "mail.", "outbound.proxy")))
        ) or table == "audit_event" and col == "login":
            continue
        if col in {"source_key", "name_key", "group_key"} or (k in HOST_FIELDS and isinstance(original, str)):
            continue
        if table in HOST_TABLES and col in {"name", "domain"}:
            continue
        if table in {"ksc_software", "ksc_software_catalog_version"} and col in {"name", "publisher", "assessment"}:
            continue
        typ, elem = cols[col]
        if (directory.external_text and col.endswith("_json") and isinstance(original, str) and len(original) > 2048
                and not directory.reference_candidate(original, document=True)):
            continue
        if (not discovery and col.endswith("_json") and isinstance(original, str)
                and len(original) <= 2048 and original.lstrip().startswith(("{", "[")) and typ not in {"json", "jsonb"}):
            new = directory.short_json(original, k, realm, directory.external_text)
            if new != original:
                result[col] = new
            continue
        val = json_value(original, col.endswith("_json")) if typ not in {"json", "jsonb"} and not elem else original
        if isinstance(val, (list, dict)):
            anchor = p if table == "asset_user_observation" and col == "data" else None
            new = visit(directory, val, field(col), realm, anchor, add_contacts=bool(anchor))
            if new != val and not discovery:
                result[col] = pack(new) if isinstance(original, str) else new
            continue
        if discovery or (original is not None and not isinstance(original, str)):
            continue
        if p and table not in {"siem_logon", "asset_group_member", "vm_host_group", "ad_finding", "asset_user_observation"} and k in USER_FIELDS:
            if k in SAM:
                new = p.account.login
            elif k in UPN:
                new = p.account.upn
            elif k in MAIL:
                new = p.account.email
            elif k in DISPLAY:
                new = p.account.cn if k == "cn" else p.account.full
            elif k in FIRST:
                new = p.account.first
            elif k in LAST:
                new = p.account.last
            elif k in DOM:
                new = DNS
            else:
                new = directory.dn(original, p) if original else "CN=" + p.account.cn + "," + BASE_DN
        elif table == "ad_domain" and col in {"dns_root", "dn", "netbios"}:
            new = {"dns_root": DNS, "dn": BASE_DN, "netbios": NETBIOS}[col]
        elif table == "siem_logon" and p and col in {"user", "domain"}:
            new = p.account.login.lower() if col == "user" else DNS
        elif table in {"asset_group_member", "vm_host_group"} and p and col in {"member_name", "member_domain"}:
            new = ref_value(directory, original, p) if col == "member_name" else DNS
        elif table in {"asset_group_member", "vm_host_group"} and col == "member_name":
            new = directory.dn(original, False) if isinstance(original, str) and DN.fullmatch(original) else original
        elif table == "vm_host_group" and col == "member_domain" and (row.get("member_local") or row.get("member_system")):
            new = original
        elif table in {"asset_group_member", "vm_host_group"} and col == "member_domain" and norm(original) in directory.domains:
            new = DNS
        elif table == "ad_finding" and p and col == "identity":
            new = ref_value(directory, original, p)
        elif k in DOM and norm(original) in directory.domains:
            new = DNS
        elif col in {"updated_by", "created_by"} or col == "name" and table in {"asset", "asset_group", "ksc_host"}:
            new = original
        elif isinstance(original, str):
            new = directory.text(original, k, realm)
        else:
            new = original
        if new != original:
            result[col] = new
    if discovery:
        return {}
    if table == "asset_user" and p and "name_key" in row:
        result["name_key"] = p.account.key
    if table == "asset_group" and not row.get("local") and str(row.get("group_key", "")).startswith("d:"):
        _, _, tail = row["group_key"].split(":", 2)
        if norm(row.get("domain")) in directory.domains:
            result["group_key"] = "d:" + DNS + ":" + tail
    if table == "siem_logon" and p and "key" in row:
        actual = dict(row, **result)
        result["key"] = digest([actual[k] for k in ("scope", "user", "domain", "src_host", "src_ip", "dst_host", "dst_ip")])
    if table == "asset_user_observation" and p and row.get("source_key"):
        key, source = row["source_key"], row.get("source")
        if source == "ksc" and "\\" in key and ":" in key:
            result["source_key"] = key.partition(":")[0] + ":" + p.account.key
        elif source == "siem" and "data" in result:
            old = json_value(row["data"])
            matches = [s for s in directory.scopes if digest([s, old.get("name_key")]) == key]
            if len(matches) == 1:
                result["source_key"] = digest([matches[0], p.account.key])
    return {k: v for k, v in result.items() if v != row.get(k)}


def stage_batch(db, batch):
    with db.cursor() as cur, cur.copy(
        "COPY pg_temp.stools_ad_plan(table_no, shape, row_tid, patch) FROM STDIN"
    ) as copy:
        for entry in batch:
            copy.write_row(entry)
    batch.clear()


def validate_keys(db, plans):
    from psycopg import sql

    indexes = db.execute("""
        SELECT n.nspname,c.relname,idx.relname,pg_get_expr(i.indpred,i.indrelid),
            COALESCE((to_jsonb(i)->>'indnullsnotdistinct')::boolean,false),
            ARRAY(SELECT pg_get_indexdef(i.indexrelid,p,true)
                  FROM generate_series(1,i.indnkeyatts) AS p ORDER BY p),
            ARRAY(SELECT a.attname FROM pg_catalog.pg_attribute a WHERE a.attrelid=i.indrelid AND a.attnum>0
                  AND (a.attnum=ANY(i.indkey) OR EXISTS (
                    SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid='pg_class'::regclass AND d.objid=i.indexrelid
                      AND d.refclassid='pg_class'::regclass AND d.refobjid=i.indrelid AND d.refobjsubid=a.attnum)))
        FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid
        JOIN pg_catalog.pg_class idx ON idx.oid=i.indexrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE i.indisunique AND i.indisvalid AND c.relpersistence<>'t'
          AND n.nspname NOT IN ('information_schema','pg_catalog')""").fetchall()
    conflicts = []
    for schema, name, index, predicate, nulls_equal, expressions, columns in indexes:
        table = (schema, name)
        if table not in plans:
            continue
        number, shapes = plans[table]
        if not any(set(keys).intersection(columns) for keys in shapes):
            continue
        # Expressions and partial-index predicates come from PostgreSQL's own DDL.
        # The effective index includes unchanged rows and the proposed values of changed rows.
        rel = sql.Identifier(*table)
        labels = [sql.Identifier("k%d" % i) for i in range(len(expressions))]
        values = sql.SQL(",").join(sql.SQL("{} AS {}").format(sql.SQL(e.replace("%", "%%")), k)
                                   for e, k in zip(expressions, labels))
        not_null = sql.SQL("true") if nulls_equal else sql.SQL(" AND ").join(
            sql.SQL("{} IS NOT NULL").format(k) for k in labels)
        query = sql.SQL("""
            WITH effective AS (
                SELECT old.* FROM ONLY {rel} old WHERE NOT EXISTS (
                    SELECT 1 FROM pg_temp.stools_ad_plan s WHERE s.table_no=%s
                      AND s.row_tid=old.ctid AND s.patch ?| %s::text[])
                UNION ALL
                SELECT v.* FROM pg_temp.stools_ad_plan s JOIN ONLY {rel} old ON old.ctid=s.row_tid
                CROSS JOIN LATERAL pg_catalog.jsonb_populate_record(old,s.patch) v
                WHERE s.table_no=%s AND s.patch ?| %s::text[]),
            proposed_keys AS (SELECT {values} FROM effective AS {tab} WHERE {predicate})
            SELECT EXISTS(SELECT 1 FROM proposed_keys WHERE {not_null}
                          GROUP BY {labels} HAVING count(*)>1 LIMIT 1)
            """).format(rel=rel, tab=sql.Identifier(name), values=values, predicate=sql.SQL((predicate or "true").replace("%", "%%")),
                        not_null=not_null, labels=sql.SQL(",").join(labels))
        if db.execute(query, (number, columns, number, columns)).fetchone()[0]:
            conflicts.append(".".join((schema, name, index)))
    if conflicts:
        raise Problem("План совпадает по уникальным ключам: " + ", ".join(conflicts))


def apply_plan(db, plans):
    from psycopg import sql

    if not plans:
        return
    db.execute("CREATE UNIQUE INDEX ON pg_temp.stools_ad_plan (table_no,row_tid)")
    db.execute("CREATE INDEX ON pg_temp.stools_ad_plan (table_no,shape)")
    db.execute("ANALYZE pg_temp.stools_ad_plan")
    print("План собран. Проверка уникальных ключей PostgreSQL.", flush=True)
    validate_keys(db, plans)
    for table, (number, shapes) in plans.items():
        print("Запись " + ".".join(table), flush=True)
        rel = sql.Identifier(*table)
        for keys, (shape, count) in shapes.items():
            assignments = sql.SQL(",").join(sql.SQL("{k}=v.{k}").format(k=sql.Identifier(k)) for k in keys)
            query = sql.SQL("""UPDATE ONLY {rel} AS dest SET {columns}
                FROM pg_temp.stools_ad_plan s
                CROSS JOIN LATERAL pg_catalog.jsonb_populate_record(NULL::{rel},s.patch) v
                WHERE s.table_no=%s AND s.shape=%s AND dest.ctid=s.row_tid""").format(
                    rel=rel, columns=assignments)
            if db.execute(query, (number, shape)).rowcount != count:
                raise Problem("Число обновлённых строк не совпало с планом: " + ".".join(table))


def run(db, pool, apply):
    from psycopg import sql
    from psycopg.types.json import set_json_loads
    set_json_loads(unpack, db)
    with db.transaction():
        # After acquiring every writer lock, READ COMMITTED includes jobs that finished while we waited.
        db.execute("SET TRANSACTION ISOLATION LEVEL " + ("READ COMMITTED" if apply else "REPEATABLE READ READ ONLY"))
        # STools asset revision and dirty-list triggers use unqualified tables in public.
        db.execute("SET LOCAL search_path = pg_catalog, public, pg_temp")
        db.execute("SET LOCAL row_security = off")
        db.execute("SET LOCAL lock_timeout = '5s'")
        tables = table_catalog(db)
        if ("public", "asset_user") not in tables or ("public", "ad_domain") not in tables:
            raise Problem("Не найдены таблицы Users и AD восстановленной базы STools.")
        if apply:
            if not db.execute("SELECT pg_try_advisory_xact_lock(1398034252, 41444)").fetchone()[0]:
                raise Problem("Уже выполняется другой запуск замены.")
            names = sql.SQL(", ").join(sql.SQL("ONLY {}").format(sql.Identifier(*t)) for t in sorted(tables))
            db.execute(sql.SQL("LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE").format(names))
        limits, sizes = storage_limits(db)
        directory = setup_directory(db, tables)
        discover_additional(db, tables, directory)
        directory.assign(pool)
        print("Уникальных доменных пользователей: %d. В исходном списке: %d." % (len(directory.people), len(pool)), flush=True)
        total = 0
        plans, oversize = {}, {}
        if apply:
            db.execute("""CREATE TEMP TABLE stools_ad_plan (
                table_no int NOT NULL, shape int NOT NULL, row_tid tid NOT NULL, patch jsonb NOT NULL
            ) ON COMMIT DROP""")
        # Check trigger- and uniqueness-sensitive identity tables before large histories.
        first = ("asset", "asset_user", "asset_group", "asset_group_member", "asset_observation",
                 "asset_user_observation", "siem_logon")
        leading = [("public", name) for name in first if ("public", name) in tables]
        remaining = sorted((t for t in tables if t not in leading), key=lambda t: (sizes.get(t, 0), t))
        for number, table in enumerate(leading + remaining):
            cols = tables[table]
            label = ".".join(table)
            if not any(c for c in cols if c not in IDS and c not in SQL_CODES and c not in TABLE_CODES.get(table[1], ())
                       and field(c) not in OPAQUE):
                continue
            size, changed = 0, 0
            shapes, batch = {}, []
            print("Проверка " + label, flush=True)
            try:
                fields = None
                if table in {("public", "ksc_software"), ("public", "vm_ksc_cve")} and not identity_columns(tuple(cols)):
                    # The catalogue name/IDs and CVE keys are immutable. All other installed/evidence fields are scanned.
                    fixed = {"id", "host_id", "software_id", "snapshot_id", "product_id", "vendor_key", "product_key",
                             "version", "assessment", "state", "cve_id"}
                    if table[1] == "ksc_software":
                        fixed.update(("name", "publisher"))
                    fields = [c for c in cols if c not in fixed]
                for loc, row in rows(db, table, cols, fields, locations=True):
                    size += 1
                    patch = transform_row(directory, table[1] if table[0] == "public" else "", row, cols)
                    if patch:
                        valid = True
                        for col, value in patch.items():
                            limit = limits.get(table, {}).get(col)
                            if limit is not None and isinstance(value, str) and len(value) > limit:
                                count, longest = oversize.get((label, col, limit), (0, 0))
                                oversize[label, col, limit] = count + 1, max(longest, len(value))
                                valid = False
                        changed += 1
                        if apply and valid:
                            keys = tuple(sorted(patch))
                            entry = shapes.setdefault(keys, [len(shapes), 0])
                            entry[1] += 1
                            batch.append((number, entry[0], loc, pack(patch)))
                            if len(batch) >= BATCH:
                                stage_batch(db, batch)
                    if size % 100000 == 0:
                        print("%s: проверено %d, замен %d" % (label, size, changed), flush=True)
                if batch:
                    stage_batch(db, batch)
                if shapes:
                    plans[table] = number, shapes
            except Exception:
                print("Этап: " + label, file=sys.stderr, flush=True)
                raise
            total += changed
            if changed:
                print("%s: изменяемых строк %d" % (label, changed), flush=True)
        if oversize:
            details = ["%s.%s: строк %d, до %d символов при лимите %d" % (label, col, n, length, maximum)
                       for (label, col, maximum), (n, length) in sorted(oversize.items())]
            raise Problem("Длина поля превышена. " + " | ".join(details))
        if apply:
            apply_plan(db, plans)
    print(("Замена зафиксирована." if apply else "Предварительный расчёт завершён. Запись выключена.")
          + " Строк с изменениями: %d." % total, flush=True)
    return total


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "По умолчанию выполняется предварительный расчёт. --apply меняет базу одной транзакцией. "
        "Запускайте на восстановленной копии. Учитывайте место под WAL и новые версии изменённых строк. "
        "На время записи приостановите импорт и синхронизации. Прерывание до COMMIT откатывает изменения. "
        "Таблицы входа в STools, пароли, SID, внешние ключи и файлы /data сохраняются. "
        "Повторный импорт прежних файлов может вернуть старые имена."
    ))
    parser.add_argument("--accounts", type=Path, default=Path(__file__).resolve().with_name("test_accounts_4000.xlsx")
                        if "__file__" in globals() else Path("test_accounts_4000.xlsx"), help="Excel-файл с учётными записями")
    parser.add_argument("--container", default="stools-api-1", help="Контейнер API STools")
    parser.add_argument("--direct", action="store_true", help="Подключиться через STOOLS_DATABASE_URL из окружения")
    parser.add_argument("--apply", action="store_true", help="Зафиксировать замену в PostgreSQL")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if not args.direct and not args.worker:
            code = Path(__file__).read_text(encoding="utf-8")
            with args.accounts.open("rb") as workbook:
                if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", args.container):
                    raise Problem("Некорректное имя контейнера API.")
                cmd = ["docker", "exec", "-i", args.container, "python", "-c", code, "--worker"]
                return subprocess.run(cmd + (["--apply"] if args.apply else []), stdin=workbook).returncode
        import psycopg
        stream = io.BytesIO(sys.stdin.buffer.read()) if args.worker else args.accounts.open("rb")
        with stream:
            pool = accounts_from_xlsx(stream)
        dsn = os.environ.get("STOOLS_DATABASE_URL", "")
        if not dsn:
            raise Problem("Переменная STOOLS_DATABASE_URL не задана.")
        with psycopg.connect(dsn.replace("postgresql+psycopg://", "postgresql://", 1),
                             autocommit=True, application_name="stools_ad_users") as db:
            run(db, pool, args.apply)
        return 0
    except KeyboardInterrupt:
        print("Прерывание. Проверьте итог процесса в контейнере перед повторным запуском.", file=sys.stderr)
        return 130
    except Problem as exc:
        print("Ошибка: " + str(exc), file=sys.stderr)
    except Exception as exc:
        code = getattr(exc, "sqlstate", None)
        messages = {"23505": "коллизия уникальных ключей", "55P03": "таблицу изменяет другая задача",
                    "40001": "конкурентное изменение", "23503": "нарушение внешней ссылки",
                    "22001": "недостаточная длина столбца", "42501": "недостаточно прав"}
        constraint = getattr(getattr(exc, "diag", None), "constraint_name", None)
        if constraint and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", constraint):
            print("Ограничение: " + constraint, file=sys.stderr)
        print("Ошибка: %s. %s" % (messages.get(code, type(exc).__name__),
              ("SQLSTATE " + code) if code else "Подробности значений скрыты."), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
