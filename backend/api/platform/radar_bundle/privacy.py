"""Keyed, typed export and independent verification of the Radar slice privacy boundary."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import ipaddress as ip
import json
import math
import re
import sqlite3
import uuid
from functools import lru_cache
from itertools import pairwise
from urllib.parse import urlsplit

from api.modules.ad.core.checks import CHECK_BY_CODE
from api.modules.assets.core.zone_rules import Rule, rule_matches
from api.modules.assets.services.external_collection import ROOT as SCANNER_DIRECTORY
from api.modules.radar.parser import (
    PARSER_VERSION,
    PASS,
    SAFE,
    STATUS_HANDLERS,
    WALLARM_MODULE,
    WALLARM_VALUES,
)
from api.modules.vm.core.software_identity import os_family, product_key, token
from api.modules.vm.core.software_match import _cpe, _literal
from api.platform.radar_bundle.errors import BundleError

from . import privacy_schema as s

CLUSTER_KEY = "nettrace.groups." + hashlib.sha256(b"").hexdigest()[:48]
VERSION = re.compile(r"(?:v?[0-9]{1,6}(?:[.:_-][0-9]{1,6}){0,7}(?:[-.]?(?:rc|alpha|beta|lts|sp)[0-9]{0,3})?)", re.IGNORECASE)
PUBLIC_PRODUCTS = frozenset("""
nginx|Apache|Apache HTTP Server|Apache Tomcat|Apache HTTPD|Microsoft|Microsoft IIS|IIS|OpenResty|HAProxy|
OpenSSL|Linux|Windows|Windows Server|Windows 10|Windows 11|Windows Server 2012|Windows Server 2012 R2|
Windows Server 2016|Windows Server 2019|Windows Server 2022|Windows Server 2025|Ubuntu|Debian|Alpine|
Red Hat|Red Hat Enterprise Linux|CentOS|Rocky Linux|AlmaLinux|Kaspersky|Kaspersky Endpoint Security|
KES|KSC|Mozilla|Firefox|Chromium|Google Chrome|curl|PHP|jQuery|jQuery UI|Bootstrap|React|React.js|
Angular|AngularJS|Vue.js|Next.js|Node.js|Express|WordPress|Drupal|Joomla|Python|Django|Flask|Java|
JavaScript|ASP.NET|Microsoft ASP.NET|Ruby|Ruby on Rails|Cloudflare|Akamai|Nginx|OpenSSH|PostgreSQL|
MySQL|MariaDB|Redis|Check Point|Cisco|Fortinet|FortiGate|Palo Alto Networks|F5|NetScaler|
Web servers|Web frameworks|Programming languages|JavaScript frameworks|JavaScript libraries|
Operating systems|CMS|CDN|Security|Reverse proxies|Framework|Library|Web server|TLSv1|TLSv1.1|TLSv1.2|TLSv1.3
""".strip().replace("\n", "").split("|"))
PRODUCERS = {name.casefold(): name for name in sorted(PUBLIC_PRODUCTS)}
PUBLIC_KEYS = {token(name) for name in PUBLIC_PRODUCTS}
OS_NAME = re.compile(
    r"(?:(?:Microsoft )?Windows(?: Server)?(?: (?:[0-9]{1,4}(?:\.[0-9]{1,5}){0,3}|XP|NT))?"
    r"(?: (?:R1|R2|Standard|Datacenter|Home|Professional|Pro|Enterprise|Education|LTSC|LTSB|x64|x86)){0,3}|"
    r"(?:Linux|Ubuntu|Debian(?: GNU/Linux)?|Red Hat Enterprise Linux|CentOS(?: Stream)?|Alpine(?: Linux)?|"
    r"Rocky Linux|AlmaLinux|Astra Linux(?: Special Edition| SE)?|Red OS|РЕД ОС|RHEL|Fedora|FreeBSD|"
    r"macOS|Mac OS X|OS X|Android|iOS|iPadOS)(?: [0-9]{1,4}(?:\.[0-9]{1,5}){0,4})?(?: LTS)?)",
    re.IGNORECASE,
)
ROLE_DNS = {"localhost", "*", "_", "."}
SERVER_VARS = {"$host", "$http_host", "$server_name", "$server_addr", "$scheme", "$request_uri", "$uri",
               "$proxy_host", "$ssl_preread_server_name"}
URI_SCHEMES = {"http", "https", "tcp", "udp", "grpc", "grpcs", "fastcgi", "uwsgi", "scgi"}
LDAP_ATTRS = {"dc", "ou", "cn", "o", "uid", "c", "l", "st", "sn", "givenname"}
DNS_TYPES = s.RR_TYPES
DATE_RE = re.compile(r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)?)?")
SAFE_PARAMS = re.compile(r"(?:down|backup|resolve|default_server|default|ssl|http2|quic|udp|proxy_protocol|reuseport|"
                         r"ipv6only=(?:on|off)|(?:weight|max_conns|max_fails|fail_timeout|backlog)=[0-9]{1,9}[smh]?)")
PORTS = re.compile(r"(?:[0-9]{1,5}(?:-[0-9]{1,5})?(?:\s*,\s*[0-9]{1,5}(?:-[0-9]{1,5})?)*)")
GPLINK = re.compile(r"\[LDAP://([^;\]]+);([0-9]{1,4})\]", re.IGNORECASE)
CLUSTER_SETTINGS = re.compile(r"nettrace\.groups\.[a-f0-9]{48}")
DECODE_RDN = re.compile(r"\\([0-9a-fA-F]{2})|\\(.)")
SPLIT_RDN = re.compile(r"(?:\\.|[^,\\])+")
BUILTIN_SID = re.compile(r"S-1-(?:0-0|1-0|2-(?:0|1)|3-[0-4]|5-(?:[124679]|1[0-9]|20|32-[0-9]{3}|80-0))")
REDACTED = "Обезличено"


def _invalid():
    raise BundleError("Форма или значение поля диагностического среза не поддерживается") from None


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _sha(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


@lru_cache(maxsize=1)
def _technologies():
    # These are names shipped with the scanner executable, never customer records.
    names = PRODUCERS.copy()
    try:
        with (SCANNER_DIRECTORY / "enthec-technologies.json").open() as stream:
            catalog = json.load(stream)
        with (SCANNER_DIRECTORY / "retire-db.json").open() as stream:
            retire = json.load(stream)
        public = [*catalog["technologies"], *retire, *(v["name"] for v in catalog["categories"].values())]
    except FileNotFoundError:
        return names
    except (OSError, ValueError, TypeError, KeyError):
        raise BundleError("Не удалось прочитать поставляемый справочник технологий") from None
    for name in public:
        if isinstance(name, str) and name:
            names.setdefault(name.casefold(), name)
    return names


def _fixed_branches(cls, extras):
    # The ipaddress release installed with STools defines its classification boundaries.
    # Nodes above any such boundary cannot swap children. Inside a homogeneous
    # subnet the keyed permutation may move addresses without changing their class.
    boundaries = [ip.ip_network(value) for value in extras]
    for name in vars(cls._constants):
        value = getattr(cls._constants, name)
        for entry in value if isinstance(value, (list, tuple)) else (value,):
            if isinstance(entry, (ip.IPv4Network, ip.IPv6Network)) and entry.version == boundaries[0].version:
                boundaries.append(entry)
    fixed = set()
    for network in boundaries:
        prefix = int(network.network_address)
        width = network.max_prefixlen
        for bits in range(network.prefixlen):
            fixed.add((bits, prefix >> (width - bits)))
    return fixed


FIXED = {
    4: _fixed_branches(ip.IPv4Address, ("0.0.0.0/32", "0.0.0.0/8", "127.0.0.1/32", "224.0.0.0/4",
                        "100.64.0.0/10", "192.0.0.9/32", "192.0.0.10/32", "192.88.99.2/32", "255.255.255.255/32")),
    6: _fixed_branches(ip.IPv6Address, ("::/128", "::1/128", "::ffff:0:0/96", "ff00::/8", "fe80::/10",
                        "fec0::/10", "2002::/16", "2001::/32")),
}
ADDRESS = {4: ip.IPv4Address, 6: ip.IPv6Address}
NETWORK = {4: ip.IPv4Network, 6: ip.IPv6Network}
# Addresses with protocol-defined identities cannot be replaced with customer-specific
# addresses (wildcards, localhost, limited broadcast, and IANA protocol endpoints).
PROTOCOL_ADDRESSES = frozenset(map(ip.ip_address, (
    "0.0.0.0", "127.0.0.1", "255.255.255.255", "192.0.0.8", "192.0.0.9", "192.0.0.10",
    "192.0.0.170", "192.0.0.171", "192.88.99.2", "::", "::1",
)))


class _Projection:
    """A verifier parses the output grammar without access to a key or correspondence map."""

    def __init__(self, key):
        self.key = key
        self.omitted_fields = 0
        if key is not None:
            # Bounded RAM while detecting clashes across the entire export. SQLite's
            # temporary database contains only tokens and keyed digests and is never archived.
            self._issued = sqlite3.connect("")
            self._issued.execute("CREATE TABLE token(value TEXT PRIMARY KEY, digest BLOB) WITHOUT ROWID")
            self._tag = lru_cache(maxsize=4096)(self._issue)
            self._permutation = lru_cache(maxsize=8192)(self._map_address)
            self._rotation = lru_cache(maxsize=32768)(self._keyed_bit)
            self._range_nodes = {}
            self._fixed_groups = set()
            self._must_move = set()
            self._ranges = set()
            self._name_rules = {}
            self._using_addresses = False

    def _issue(self, namespace, value, prefix):
        digest = hmac.digest(self.key, (namespace + "\0" + value).encode(), "sha256")
        if prefix == "uuid":
            raw = bytearray(digest[:16])
            raw[6] = 0x80 | (raw[6] & 15)
            raw[8] = 0x80 | (raw[8] & 63)
            raw[10] = 0xF3
            token = str(uuid.UUID(bytes=bytes(raw)))
        elif prefix == "sid":
            numbers = [int.from_bytes(digest[i:i+4], "big") for i in (0, 4, 8)]
            numbers[0] = 0xF3000000 | (numbers[0] & 0xFFFFFF)
            token = "S-1-5-21-" + "-".join(map(str, numbers))
        elif prefix == "rid":
            token = str(0x80000000 | (int.from_bytes(digest[:4], "big") & 0x7FFFFFFF))
        elif prefix == "fingerprint":
            token = "f3ab" + digest.hex()[4:]
        elif prefix == "set-":
            token = "set-f3" + digest.hex()[:14]
        else:
            token = prefix + digest.hex()[:14]
        cursor = self._issued.execute("INSERT OR IGNORE INTO token VALUES (?,?)", (token, digest))
        if not cursor.rowcount:
            previous = self._issued.execute("SELECT digest FROM token WHERE value=? LIMIT 1", (token,)).fetchone()
            if previous[0] != digest:
                raise BundleError("Обнаружена коллизия псевдонимов диагностического среза")
        return token

    def tag(self, namespace, value, prefix="x"):
        if value == "":
            return ""
        if self.key is None:
            patterns = {
                "uuid": r"[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-f3[0-9a-f]{10}",
                "sid": r"S-1-5-21-[0-9]{10}-[0-9]{1,10}-[0-9]{1,10}", "rid": r"[0-9]{10}",
                "set-": r"set-f3[0-9a-f]{14}", "fingerprint": r"f3ab[0-9a-f]{60}",
            }
            if not re.fullmatch(patterns.get(prefix, re.escape(prefix) + "[0-9a-f]{14}"), value):
                _invalid()
            return value
        return self._tag(namespace, value, prefix)

    def _range_group(self, node):
        root = node
        while self._range_nodes[root] != root:
            root = self._range_nodes[root]
        while node != root:
            parent = self._range_nodes[node]
            self._range_nodes[node] = root
            node = parent
        return root

    def _keyed_bit(self, purpose, family, depth, stem):
        code = bytes((family, depth)) + stem.to_bytes((depth + 7) // 8, "big")
        return hmac.digest(self.key, purpose + code, "sha256")[0] & 1

    def _reserve_range(self, lo, hi):
        if lo.version != hi.version or int(lo) > int(hi):
            _invalid()
        width, low, high = lo.max_prefixlen, int(lo), int(hi)
        common = width - (low ^ high).bit_length()
        full = (1 << (width - common)) - 1
        identity = (lo.version, low, high)
        if identity in self._ranges or low & full == 0 and high & full == full:
            return
        if self._using_addresses:
            raise BundleError("Новый диапазон обнаружен после начала обезличивания адресов")
        self._ranges.add(identity)
        # All branches along the two interval boundaries must preserve order
        # together (or reverse it together). Overlapping intervals share these
        # constraints. Class boundaries force the whole group to preserve order.
        first = None
        for point in (low, high):
            for depth in range(common, width):
                family, bits, stem = lo.version, depth, point >> (width - depth)
                if family == 6 and bits >= 96 and stem >> (bits - 96) == 0xffff:
                    family, bits = 4, bits - 96
                    stem &= (1 << bits) - 1
                node = family, bits, stem
                self._range_nodes.setdefault(node, node)
                root = self._range_group(node)
                prior = first if first is not None else root
                first = min(prior, root)
                if prior in self._fixed_groups or root in self._fixed_groups or (bits, stem) in FIXED[family]:
                    self._fixed_groups.add(first)
                if (prior in self._must_move or root in self._must_move or all(
                    (d, stem >> (bits - d)) in FIXED[family] for d in range(bits)
                )):
                    self._must_move.add(first)
                self._range_nodes[prior] = self._range_nodes[root] = first

    def reserve_ranges(self, document):
        """Register ranges during the existing source inventory pass, before masking any address."""
        if isinstance(document, dict):
            for child in document.values():
                self.reserve_ranges(child)
        elif isinstance(document, str):
            document = document.strip()
            if re.fullmatch(r"[0-9a-fA-F:.]{2,48}\s*-\s*[0-9a-fA-F:.]{2,48}", document):
                try:
                    lo, hi = (ip.ip_address(x.strip()) for x in document.split("-"))
                except ValueError:
                    return
                self._reserve_range(lo, hi)
        elif isinstance(document, (list, tuple)):
            for child in document:
                self.reserve_ranges(child)

    def _map_address(self, raw):
        self._using_addresses = True
        if raw.version == 6 and raw.ipv4_mapped is not None:
            return ip.IPv6Address((0xffff << 32) | int(self._permutation(raw.ipv4_mapped)))
        original = int(raw)
        masked = 0
        moved = False
        width = raw.max_prefixlen
        for depth in range(width):
            stem = original >> (width - depth)
            flip = 0
            node = raw.version, depth, stem
            if node in self._range_nodes:
                group = self._range_group(node)
                if group not in self._fixed_groups:
                    flip = 1 if group in self._must_move else self._rotation(b"range/", *group)
            elif (depth, stem) not in FIXED[raw.version]:
                # Derange at the first available branch. Every remaining free branch,
                # including the last host bit, has its own keyed rotation.
                flip = self._rotation(b"ip/", *node) if moved else 1
            masked = (masked << 1) | (flip ^ ((original >> (width - depth - 1)) & 1))
            moved |= bool(flip)
        result = ADDRESS[raw.version](masked)
        for prop in ("is_global", "is_private", "is_multicast", "is_reserved", "is_loopback", "is_unspecified", "is_link_local"):
            if getattr(raw, prop) != getattr(result, prop):
                raise BundleError("Не удалось сохранить класс адреса при обезличивании")
        return result

    def _endpoint(self, raw, mapped):
        underlying = getattr(raw, "ipv4_mapped", None) or raw
        if self.key is not None and raw == mapped and underlying not in PROTOCOL_ADDRESSES:
            raise BundleError("Топология не позволяет скрыть исходный адрес при сохранении обязательных границ")
        return mapped

    def address(self, value):
        if "%" in value:
            _invalid()
        addr = ip.ip_address(value)
        return addr if self.key is None else self._endpoint(addr, self._permutation(addr))

    def network(self, value):
        if not value:
            return ""
        if "-" in value:
            lo, hi = (ip.ip_address(t.strip()) for t in value.split("-", 1))
            target = []
            for block in ip.summarize_address_range(lo, hi):
                addr = self._permutation(block.network_address) if self.key is not None else block.network_address
                target.append(NETWORK[block.version]((addr, block.prefixlen), strict=False))
            target.sort(key=lambda block: int(block.network_address))
            # A single NetTrace range cannot encode a hole. Never invent an edge.
            if any(int(a.broadcast_address) + 1 != int(b.network_address) for a, b in pairwise(target)):
                raise BundleError("Диапазон адресов невозможно представить одной непрерывной границей после обезличивания")
            if len(target) > 1 or lo == hi:
                self._endpoint(lo, target[0].network_address)
                self._endpoint(hi, target[-1].broadcast_address)
            return f"{target[0].network_address}-{target[-1].broadcast_address}"
        if "/" in value:
            block = ip.ip_network(value, strict=False)
            addr = self._permutation(block.network_address) if self.key is not None else block.network_address
            if block.prefixlen == block.max_prefixlen:
                self._endpoint(block.network_address, addr)
            return str(NETWORK[block.version]((addr, block.prefixlen), strict=False))
        return str(self.address(value))

    def host(self, value):
        if value == "":
            return ""
        lowered = value.casefold()
        if lowered in ROLE_DNS:
            return lowered
        if lowered.startswith(".") and not lowered.startswith(".."):
            return "." + self.host(lowered[1:])
        try:
            return str(self.address(lowered))
        except ValueError as exc:
            if isinstance(exc, BundleError):
                raise
        if lowered.startswith(("$", "~")):
            return self.variable(lowered) if lowered.startswith("$") else "~" + self.tag("host-regex", value[1:])
        absolute = lowered.endswith(".")
        labels = lowered.removesuffix(".").split(".")
        if any(not x for x in labels):
            if self.key is None:
                _invalid()
            return "~" + self.tag("malformed-host", value)
        output = []
        for label in labels:
            if label == "*":
                output.append("*")
            else:
                normalized = label if self.key is None else label.encode("idna").decode().lower() if len(label) < 64 else label
                output.append(self.tag("name", normalized, "h"))
        result = ".".join(output) + ("." if absolute else "")
        if len(result.rstrip(".")) > 253:
            raise BundleError("Глубина доменного имени не поддерживается форматом среза")
        return result

    def user(self, value):
        if value.endswith("$") and value != "$":
            return self.user(value[:-1]) + "$"
        if "@" in value:
            name, domain = value.rsplit("@", 1)
            return self.tag("name", name.casefold(), "h") + "@" + self.host(domain)
        if "\\" in value:
            domain, name = value.split("\\", 1)
            return self.host(domain) + "\\" + self.tag("name", name.casefold(), "h")
        return self.tag("name", value.casefold(), "h")

    def dn(self, value):
        if not value:
            return ""
        parts = SPLIT_RDN.findall(value)
        if ",".join(parts) != value:
            _invalid()
        out = []
        for index, part in enumerate(parts):
            attr, sep, text = part.strip().partition("=")
            attr = attr.lower()
            if not sep or not text or attr not in LDAP_ATTRS:
                _invalid()
            # Escaped separators are data, never delimiters in the exported DN.
            text = DECODE_RDN.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], text)
            if attr == "dc":
                label = self.host(text)
            elif attr == "cn" and text.casefold() == "foreignsecurityprincipals":
                label = "ForeignSecurityPrincipals"
            elif (attr == "cn" and index == 0 and len(parts) > 1
                  and parts[1].strip().casefold() == "cn=foreignsecurityprincipals"):
                label = self.sid(text)
            else:
                label = self.tag("name", text.casefold(), "h")
            out.append(attr.upper() + "=" + label)
        return ",".join(out)

    def rid(self, value):
        if type(value) is not int or not 0 <= value <= 0xffffffff:
            _invalid()
        if value < 1000:
            return value
        out = int(self.tag("ad-rid", str(value), "rid"))
        if not 0x80000000 <= out <= 0xffffffff:
            _invalid()
        return out

    def sid(self, value):
        if self.key is not None:
            value = value.upper()
        if not value or BUILTIN_SID.fullmatch(value):
            return value
        match = re.fullmatch(r"(S-1-5-21-([0-9]{1,10})-([0-9]{1,10})-([0-9]{1,10}))(?:-([0-9]{1,10}))?", value, re.IGNORECASE)
        if match and all(int(x) <= 0xffffffff for x in match.groups()[1:] if x):
            domain = self.tag("ad-domain", match[1].upper(), "sid")
            if self.key is None and (int(match[2]) >> 24) != 0xF3:
                _invalid()
            return domain + ("-" + str(self.rid(int(match[5]))) if match[5] is not None else "")
        # Foreign-security-principal lookups extract an actual SID from the CN.
        if self.key is None:
            _invalid()
        return self.tag("other-sid", value, "sid") + "-999"

    def variable(self, value):
        if value in SERVER_VARS:
            return value
        if value.startswith("${") and value.endswith("}"):
            return "${" + self.tag("variable", value[2:-1]) + "}"
        return "$" + self.tag("variable", value.removeprefix("$"))

    def path(self, value, separator="/"):
        return separator.join(self.tag("name", segment.casefold(), "h") if segment else ""
                              for segment in value.split(separator))

    def url(self, value, *, authority=False):
        if not value:
            return ""
        if self.key is None and re.fullmatch(r"x[0-9a-f]{14}", value):
            return value
        if value.startswith("unix:"):
            # nginx can embed a UNIX socket in an upstream URL.
            path, colon, rest = value[5:].partition(":")
            return "unix:" + self.path(path) + (":" + self.path(rest) if colon else "")
        if value.startswith("$") and not any(c in value for c in "/?#"):
            return self.variable(value)
        scheme_present = "://" in value
        scheme_relative = value.startswith("//")
        if not scheme_present and not scheme_relative and not authority:
            if value.startswith("/"):
                return self.path(value.split("?", 1)[0].split("#", 1)[0])
            return self.tag("non-url", value)
        parsed = urlsplit(value if scheme_present or scheme_relative else "//" + value)
        if parsed.scheme and parsed.scheme not in URI_SCHEMES:
            return self.tag("non-url", value)
        if not parsed.hostname:
            return self.tag("non-url", value)
        hostname = self.host(parsed.hostname)
        if ":" in hostname:
            hostname = "[" + hostname + "]"
        port = ":" + str(parsed.port) if parsed.port is not None else ""
        prefix = parsed.scheme + "://" if scheme_present else "//" if scheme_relative else ""
        # Userinfo is discarded. Query and fragment contents are replaced as wholes.
        return (prefix + hostname + port + self.path(parsed.path)
                + ("?q=" + self.tag("query", parsed.query.removeprefix("q=") if self.key is None else parsed.query)
                   if parsed.query else "")
                + ("#" + self.tag("fragment", parsed.fragment) if parsed.fragment else ""))

    def route(self, value):
        if not value or value in ("(server)", "/", "*"):
            return value
        if value.startswith("@"):
            return "@" + self.tag("name", value[1:].casefold(), "h")
        op, sep, loc = value.partition(" ")
        if sep and op in ("=", "^~", "~", "~*"):
            return op + " " + (self.path(loc) if op in ("=", "^~") else self.tag("location-regex", loc))
        return self.path(value)

    def destination(self, value):
        if not value or value in STATUS_HANDLERS:
            return value
        first, sep, rest = value.partition(" ")
        if re.fullmatch(r"[1-5][0-9]{2}", first):
            return first + (" " + self.url(rest) if sep else "")
        if value.startswith("/"):
            return self.path(value)
        return self.url(value, authority=True)

    def service(self, value):
        if value in ("", "—") or value.lower() in ("any", "original", "tcp", "udp", "icmp", "http", "https", "ssh"):
            return value.lower()
        if (len(value) <= 2048 and PORTS.fullmatch(value)
                and all(0 <= int(port) <= 65535 for port in re.findall("[0-9]+", value))):
            return value
        if re.fullmatch(r"[0-9]{1,5}->[0-9]{1,5}", value):
            return value
        return self.tag("service", value)

    def listen(self, value):
        if not value:
            return ""
        words = value.split()
        sock = words[0]
        if sock.isascii() and sock.isdigit() and len(sock) <= 5:
            if not 0 <= int(sock) <= 65535:
                _invalid()
        elif sock.startswith("unix:"):
            sock = self.url(sock)
        elif sock.startswith("$"):
            sock = self.variable(sock)
        else:
            host, sep, port = sock.rpartition(":")
            if sep and port.isascii() and port.isdigit() and len(port) <= 5:
                if int(port) > 65535:
                    _invalid()
                clean = self.host(host.strip("[]"))
                sock = ("[" + clean + "]" if ":" in clean else clean) + ":" + port
            else:
                sock = self.host(sock)
        return " ".join([sock, *self.params(words[1:])])

    def params(self, values):
        return [word if SAFE_PARAMS.fullmatch(word) else self.tag("nginx-param", word) for word in values]

    def vmkey(self, value, *, finding=False):
        parts = value.rsplit("|", 2 if finding else 1)
        if len(parts) != (3 if finding else 2):
            _invalid()
        name, address = parts[:2]
        name = name if re.fullmatch(r"asset:[1-9][0-9]{0,17}", name) else self.host(name)
        parts = [name, str(self.address(address)) if address else ""]
        if finding:
            parts.append(self.scalar("cve", value.rsplit("|", 1)[1], {}))
        return "|".join(parts)

    def sourcekey(self, value, item):
        if not value:
            return ""
        source = item.get("source")
        if source == "vm":
            return self.vmkey(value)
        if source == "ad":
            return self.dn(value) if "=" in value else self.sid(value)
        if source == "ksc":
            owner, sep, key = value.partition(":")
            if sep and re.fullmatch("[0-9]{1,10}", owner):
                return owner + ":" + self.tag("ksc-host", key)
            return self.tag("ksc-host", value)
        return self.tag("source-key", value)

    def settingkey(self, value):
        if value in ("radar.scanfactory.hosts", "vm"):
            return value
        if CLUSTER_SETTINGS.fullmatch(value) and (self.key is not None or value == CLUSTER_KEY):
            return CLUSTER_KEY
        raise BundleError("Настройка не входит в диагностический срез")

    def ng_setting(self, item):
        if not isinstance(item, dict):
            _invalid()
        name = item.get("name")
        if not isinstance(name, str):
            _invalid()
        names = SAFE | {"load_module", "http", "events", "stream", "mail", "map", "geo", "if", "set", "[директива скрыта]"}
        shape = s.fields(filename="file", integer="line depth", flag="block", route="location") | {
            "name": names, "scope": s.one_of("global main http server location stream"),
        }
        raw = item.get("value", "")
        if not isinstance(raw, str):
            _invalid()
        safe = ""
        if name in WALLARM_VALUES and raw in WALLARM_VALUES[name] or name == "disable_acl" and raw in ("off", "on") or name == "load_module" and raw == WALLARM_MODULE:
            safe = raw
        elif name == "listen":
            safe = self.listen(raw)
        elif name == "server_name":
            safe = " ".join(self.host(n) for n in raw.split())
        elif name in PASS | {"return"}:
            safe = self.destination(raw)
        elif name == "location":
            safe = self.route(raw)
        elif name in ("allow", "deny") and raw:
            if raw in ("all", "unix:"):
                safe = raw
            else:
                try:
                    safe = self.network(raw)
                except ValueError as exc:
                    if isinstance(exc, BundleError):
                        raise
                    safe = self.tag("nginx-access", raw)
        elif raw:
            safe = REDACTED
        filtered = self.object(shape, {k: v for k, v in item.items() if k != "value"})
        if "value" in item:
            filtered["value"] = safe
        return filtered

    def dns_key(self, value):
        if value == "SOA zone":
            return value
        kind, sep, owner = value.partition(" ")
        if not sep or kind not in DNS_TYPES:
            _invalid()
        return kind + " " + self.host(owner)

    def dns_records(self, value):
        if not isinstance(value, dict):
            _invalid()
        out = {}
        for key, record in value.items():
            if not isinstance(key, str) or not isinstance(record, dict):
                _invalid()
            kind = record.get("type")
            if kind not in DNS_TYPES or key != f"{kind} {record.get('owner')}":
                _invalid()
            if kind in ("A", "AAAA"):
                values = "ip"
            elif kind == "MX":
                values = s.fields(host="host", integer="priority")
            elif kind == "SOA":
                values = s.fields(host="primary contact", integer="serial refresh retry expire minimum")
            else:
                values = "host"
            clean_key = self.dns_key(key)
            if clean_key in out:
                _invalid()
            out[clean_key] = self.object(s.fields(host="owner canonical", integer="ttl", date="at")
                                        | {"type": DNS_TYPES, "status": s.STATUS, "values": [values]}, record)
        return out

    def cpe(self, value):
        parts = _cpe(value)
        if not parts or parts[2] not in ("a", "o", "h"):
            return self.tag("invalid-cpe", value)
        normalized = product_key(_literal(parts[3]), _literal(parts[4]))
        for index in range(3, len(parts)):
            part = parts[index]
            if part in ("", "*", "-"):
                continue
            if re.search(r"(?<!\\)[*?]", part):
                # The matcher treats patterns in identities/versions as non-exact.
                parts[index] = "*?" + self.tag("cpe-pattern", part[2:] if self.key is None else part)
            elif index in (3, 4):
                parts[index] = self.scalar("productkey", normalized[index - 3], {})
            elif index == 5:
                parts[index] = self.scalar("version", _literal(part), {})
            elif index == 10 and part in ("windows", "linux", "macos", "android", "ios"):
                parts[index] = part
            else:
                parts[index] = self.tag("cpe-attribute", _literal(part))
        return ":".join(parts)

    def configuration(self, item, depth=0):
        if depth > 16:
            _invalid()
        shape = {"operator": s.one_of("AND OR"), "negate": "flag", "cpeMatch": [
            s.fields(flag="vulnerable", cpe="criteria",
                     version="versionStartIncluding versionStartExcluding versionEndIncluding versionEndExcluding")
        ]}
        nested = ("nodes", "children")
        result = self.object(shape, {k: v for k, v in item.items() if k not in nested})
        for key in nested:
            if key in item:
                if not isinstance(item[key], list):
                    _invalid()
                result[key] = [self.configuration(child, depth + 1) for child in item[key]]
        return result

    def scalar(self, kind, value, item):
        if kind == "off":
            return False
        if kind == "null":
            return None
        if kind in ("empty", "search", "emptyjson", "emptylistjson"):
            return {"empty": "", "search": "", "emptyjson": "{}", "emptylistjson": "[]"}[kind]
        if value is None:
            return None
        if kind == "integer":
            if type(value) is not int or not -(2**63) <= value < 2**63:
                _invalid()
            return value
        if kind == "native_int":
            if type(value) is str and re.fullmatch(r"-?[0-9]{1,10}", value):
                return int(value)
            return self.scalar("integer", value, {})
        if kind == "subnet" and type(value) is int:
            if not 0 <= value <= 128:
                _invalid()
            return value
        if kind == "rid":
            return self.rid(value)
        if kind == "flag":
            if type(value) is not bool:
                _invalid()
            return value
        if kind == "presence":
            return bool(value)
        if kind == "number":
            if type(value) not in (int, float) or not math.isfinite(value):
                _invalid()
            return value
        if kind == "numberlabel" and type(value) is int:
            return self.scalar("integer", value, item)
        if kind == "port":
            if type(value) is not int or not 0 <= value <= 65535:
                _invalid()
            return value
        if kind == "nginx_setting":
            return self.ng_setting(value)
        if kind == "dns_records":
            return self.dns_records(value)
        if kind == "principals":
            if not isinstance(value, dict):
                _invalid()
            cleaned = {self.sid(k): self.object({"name": "user"}, v) for k, v in value.items()}
            if len(cleaned) != len(value):
                _invalid()
            return cleaned
        if kind == "effective_policies":
            if not isinstance(value, dict):
                _invalid()
            shape = [s.fields(native_int="KLPOL_ID KLPOL_GROUP_ID")]
            policies = {}
            for gid, group in value.items():
                if not isinstance(gid, str) or not re.fullmatch(r"0|[1-9][0-9]{0,9}", gid):
                    _invalid()
                policies[gid] = self.project(shape, group, {})
            return policies
        if kind == "firewall_entry":
            by_kind = {"rule": s.FW_RULE, "policy": s.FW_POLICY, "object": s.FW_OBJECT}
            if item.get("kind") not in by_kind:
                _invalid()
            return self.object(by_kind[item["kind"]], value)
        if kind == "settingvalue":
            setting = self.settingkey(item["key"])
            document = json.loads(value) if isinstance(value, str) else value
            shape = {CLUSTER_KEY: s.CLUSTERS, "vm": s.VM_SETTINGS, "radar.scanfactory.hosts": s.SCANFACTORY}[setting]
            return _canonical(self.object(shape, document))
        if not isinstance(value, str):
            _invalid()
        if kind == "settingkey":
            return self.settingkey(value)
        if kind == "unchecked":
            return "{}" if value.strip() == "{}" else '{"omitted":true}'
        if kind == "adcheck":
            return value if value in CHECK_BY_CODE else self.tag("ad-check", value)
        if kind == "addetails":
            if item.get("check") not in ("AdminPasswordAge", "SmartcardPassword"):
                return "{}"
            details = json.loads(value)
            age = details.get("password_age_days") if isinstance(details, dict) else None
            return _canonical({"password_age_days": age}) if type(age) is int and 0 <= age <= 2**31-1 else "{}"
        if kind == "date":
            if not DATE_RE.fullmatch(value):
                _invalid()
            dt.datetime.fromisoformat(value)
            return value
        if kind == "configurations":
            configs = json.loads(value)
            if not isinstance(configs, list):
                _invalid()
            return _canonical([self.configuration(config) for config in configs])
        if kind == "digest":
            # Calculated from the transformed document in row().
            return ""
        if not value:
            return ""
        if kind == "host":
            return self.host(value)
        if kind == "vmhost":
            return value if re.fullmatch(r"asset:[1-9][0-9]{0,17}", value) else self.host(value)
        if kind == "user":
            return self.user(value)
        if kind == "dn":
            return self.dn(value)
        if kind == "sid":
            return self.sid(value)
        if kind == "uid":
            return self.tag("id", value, "uuid")
        if kind == "kschost":
            return self.tag("ksc-host", value)
        if kind == "setid":
            return self.tag("snapshot-set", value, "set-")
        if kind == "fingerprint":
            return self.tag("fingerprint", value, "fingerprint")
        if kind == "filename":
            return self.tag("file", value)
        if kind == "zonetag" and self.key is None and re.fullmatch(r"z[0-9a-f]{14}", value):
            return value
        if kind == "zone" and value == "External":
            return value
        if kind in ("label", "zonetag", "zone"):
            return self.tag("name", value.casefold(), "h")
        if kind == "iface":
            return self.tag("interface", value)
        if kind == "text":
            return self.tag("text", value)
        if kind == "skip":
            return self.project(s.SCAN_ERRORS, value, item)
        if kind == "technology":
            names = _technologies()
            return names.get(value.casefold()) or self.tag("technology", value.casefold())
        if kind == "product":
            return PRODUCERS[value.casefold()] if value.casefold() in PRODUCERS else self.tag("product", value.casefold())
        if kind == "productkey":
            key = token(value)
            return key if key in PUBLIC_KEYS else self.tag("product", key)
        if kind == "os":
            if OS_NAME.fullmatch(value):
                return value
            family = os_family(value)
            if family:
                text = value.removeprefix(family + " ") if self.key is None else value
                return family + " " + self.tag("os", text)
            return self.tag("os", value)
        if kind == "lifecycleproduct":
            if value in {"centos-stream", "centos", "rhel", "debian", "ubuntu", "redos", "astra", "windows", "windows-server"}:
                return value
            return self.tag("lifecycle-product", value)
        if kind == "lifecyclekey":
            if item.get("product") == "rhel" and re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]{1,2})?", value):
                return value
            if value.startswith("se/"):
                return "se/" + self.tag("release-key", value[3:])
            return self.tag("release-key", value)
        if kind == "tlsid":
            if value in {"RSA", "DSA", "EC", "ECDSA", "Ed25519", "Ed448", "serverAuth", "clientAuth",
                         "codeSigning", "emailProtection", "timeStamping", "rsaEncryption"} or re.fullmatch(
                r"(?:sha(?:1|224|256|384|512)(?:WithRSAEncryption)?|ecdsa-with-SHA(?:256|384|512)|"
                r"(?:TLS_)?(?:ECDHE[-_](?:RSA|ECDSA)[-_])?(?:AES[-_]?(?:128|256)[-_](?:GCM|CBC)|"
                r"CHACHA20[-_]POLY1305)[-_]SHA(?:256|384|512))", value, re.IGNORECASE
            ):
                return value
            return self.tag("tls-algorithm", value)
        if kind == "version":
            return value if VERSION.fullmatch(value) else self.tag("version", value)
        if kind == "numberlabel":
            return value if re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){0,5}", value) else self.tag("rule-number", value)
        if kind == "cve":
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", value):
                _invalid()
            return value
        if kind == "advisory":
            if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", value):
                return value
            return self.tag("advisory", value)
        if kind == "gplink":
            matches = list(GPLINK.finditer(value))
            if "".join(m[0] for m in matches) != value:
                _invalid()
            return "".join("[LDAP://" + self.dn(m[1]) + ";" + m[2] + "]" for m in matches)
        if kind == "ip":
            return str(self.address(value))
        if kind == "network":
            return self.network(value)
        if kind == "subnet":
            # NetTrace uses either a prefix length or a dotted decimal netmask.
            if re.fullmatch(r"[0-9]{1,3}", value) and int(value) <= 128:
                return value
            mask = ip.IPv4Network("0.0.0.0/" + value).netmask
            if str(mask) != value:
                _invalid()
            return value
        if kind == "cpe":
            return self.cpe(value)
        if kind == "rulevalue":
            match = item.get("match")
            if match == "cidr":
                return self.network(value)
            if match == "tag":
                return self.scalar("zonetag", value.strip(), {})
            if self.key is not None and match in ("name_glob", "name_prefix", "name_contains"):
                return self.tag("zone-rule", str(item["id"]), "z")
            _invalid()
        if kind in ("literal", "addressvalue"):
            if value.lower() in ("any", "original", "all"):
                return value.lower()
            if kind == "literal" and (PORTS.fullmatch(value) or value == "—"):
                return self.service(value)
            try:
                return self.network(value)
            except ValueError as exc:
                if isinstance(exc, BundleError):
                    raise
            return self.tag("network-object", value)
        if kind == "service":
            return self.service(value)
        if kind == "listen":
            return self.listen(value)
        if kind == "route":
            return self.route(value)
        if kind == "path":
            return "/".join(self.tag("name", part.casefold(), "h") if part else ""
                            for part in re.split(r"[/\\]", value))
        if kind == "params":
            return " ".join(self.params(value.split()))
        if kind == "destination":
            return self.destination(value)
        if kind in ("url", "endpoint"):
            return self.url(value, authority=kind == "endpoint")
        if kind == "san":
            if value.startswith("DNS:"):
                return "DNS:" + self.host(value[4:])
            for prefix in ("IP Address:", "IP:"):
                if value.startswith(prefix):
                    return prefix + str(self.address(value[len(prefix):].strip()))
            if value.startswith("URI:"):
                return "URI:" + self.url(value[4:])
            return self.host(value)
        if kind == "dns_key":
            return self.dns_key(value)
        if kind == "sourcekey":
            return self.sourcekey(value, item)
        if kind == "vmkey":
            return self.vmkey(value)
        if kind == "statekey" and item.get("module") == "vm":
            return self.vmkey(value, finding=True)
        if kind in ("statekey", "findingkey"):
            return self.tag("finding-key", value)
        _invalid()

    def project(self, shape, value, item):
        if isinstance(shape, dict):
            return self.object(shape, value) if value is not None else None
        if isinstance(shape, list):
            if value is None:
                return None
            if not isinstance(value, list):
                _invalid()
            return [self.project(shape[0], v, item) for v in value]
        if isinstance(shape, (set, frozenset)):
            if value is None or value == "" or isinstance(value, str) and value in shape:
                return value
            if not isinstance(value, str):
                _invalid()
            return self.tag("enumeration", value)
        return self.scalar(shape, value, item)

    def object(self, shape, item):
        if not isinstance(item, dict):
            _invalid()
        unknown = len(item.keys() - shape.keys())
        if unknown:
            if self.key is None:
                raise BundleError("В срезе обнаружено поле вне разрешённой схемы")
            self.omitted_fields += unknown
        return {key: self.project(shape[key], value, item) for key, value in item.items() if key in shape}

    def row(self, table, row):
        if table not in s.TABLES:
            raise BundleError("Неизвестная таблица диагностического среза")
        try:
            clean = self.object(s.TABLES[table], row)
            if self.key is not None and table == "network_zone_rule" and row.get("match", "").startswith("name_"):
                # The generation is read-only. Preserve each predicate's exact
                # match set over its networks without exporting a reversible title.
                rule = Rule(row["id"], 0, True, "", row["match"], row["value"])
                self._name_rules[rule.id] = (rule, clean["value"])
                clean["match"] = "tag"
            if self.key is not None and table == "network" and self._name_rules:
                selected = [tag for rule, tag in self._name_rules.values() if
                            rule_matches(rule, title=row["title"], tags=(), cidr=row["cidr"])]
                if selected:
                    clean["implicit_tags"] = [*(clean.get("implicit_tags") or []), *sorted(selected)]
            if table == "radar_snapshot" and not 0 <= clean.get("document", {}).get("parser_version", 0) <= PARSER_VERSION:
                raise BundleError("Версия разбора снимка nginx не поддерживается")
            if table in ("asset_external_scan_bundle", "asset_external_scan_import"):
                manifest = row.get("manifest", row.get("metadata_json", {}).get("manifest", {}))
                if "schema" in manifest and manifest["schema"] not in s.MANIFEST["schema"]:
                    raise BundleError("Версия манифеста External domains не поддерживается")
                if any(item.get("schema_version", "1.0") != "1.0" for item in row.get("metadata_json", {}).get("reports", [])):
                    raise BundleError("Версия отчёта External domains не поддерживается")
            if table == "radar_snapshot" and "sha256" in row:
                clean["sha256"] = _sha(clean["document"])
            elif table == "radar_nettrace_evaluation" and "request_hash" in row:
                # Match nettrace_service.request_hash, including json.dumps whitespace.
                clean["request_hash"] = hashlib.sha256(json.dumps(clean["request"], sort_keys=True).encode()).hexdigest()
            elif table == "asset_external_scan_import" and "digest" in row:
                clean["digest"] = _sha([clean["bundle_id"], clean["run_id"], clean["metadata_json"]])
            if table == "radar_firewall_entry" and "ref" in clean and "data" in clean:
                field = "rule_id" if clean["kind"] == "rule" else "id"
                if clean["ref"] != clean["data"].get(field):
                    raise BundleError("Идентификаторы ссылки и записи политики расходятся")
            if (table == "radar_nettrace_device" and clean.get("document", {}).get("device", {}).get("id") is not None
                    and clean.get("device_id") != clean["document"]["device"]["id"]):
                raise BundleError("Идентификаторы устройства в снимке расходятся")
            if (table == "asset_external_scan_result" and clean.get("data", {}).get("target")
                    and clean["target"] != clean["data"]["target"]):
                raise BundleError("Адрес отчёта не совпадает с адресом вложенного результата")
            return clean
        except BundleError:
            raise
        except (TypeError, ValueError, UnicodeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError):
            raise BundleError("Неподдерживаемый формат записи в разделе " + table) from None

    def native(self, module, document):
        if module not in s.NATIVE:
            raise BundleError("Неизвестный вид файлового снимка")
        try:
            if document.get("format") != "stools-" + module + "/1":
                raise BundleError("Неизвестная версия файлового снимка")
            clean = self.object(s.NATIVE[module], document)
            if module == "ad" and not (clean.get("collected_at") and clean["domain"]["sid"] and clean["domain"]["dn"]):
                raise BundleError("Не заполнены обязательные поля снимка AD")
            if module == "ksc" and not (clean["server"]["name"] and clean["server"]["collected_at"]):
                raise BundleError("Не заполнены обязательные поля снимка KSC")
            return clean
        except BundleError:
            raise
        except (TypeError, ValueError, UnicodeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError):
            raise BundleError("Неподдерживаемый формат файлового снимка " + module) from None


class Masker(_Projection):
    def __init__(self, key: bytes):
        if not isinstance(key, bytes) or len(key) < 16:
            raise BundleError("Для обезличивания требуется ключ длиной не менее 16 байт")
        super().__init__(key)


def verify_row(table, row):
    checked = _Projection(None).row(table, row)
    if _canonical(checked) != _canonical(row):
        raise BundleError("Запись не соответствует обезличенной форме раздела " + table)


def verify_native(module, document):
    checked = _Projection(None).native(module, document)
    if _canonical(checked) != _canonical(document):
        raise BundleError("Файловый снимок не соответствует обезличенной форме")
