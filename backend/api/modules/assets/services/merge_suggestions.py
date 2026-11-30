"""Explainable, read-only duplicate-host suggestions from current source observations."""
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import combinations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from api.modules.assets.core.matching import normalize_fqdn, normalize_name
from api.modules.assets.models import Asset, AssetObservation

LABEL = re.compile(r'^[a-z0-9_][a-z0-9_-]*$', re.IGNORECASE)
SHARED = re.compile(r'\b(?:vip|vrrp|hsrp|cluster|кластер)\b|/', re.IGNORECASE)
NAT = re.compile(r'^nat\s+to\s+([a-z0-9_.\\$-]+)$', re.IGNORECASE)
INSIDE = re.compile(r'(?:^|[;,\n])\s*IN\s*:\s*([0-9a-f:.]+)(?=$|[\s;,])', re.IGNORECASE)
GENERIC = {'localhost', 'unknown', 'none', 'default', 'host', 'server', 'unnamed'}
MAX_PAIRS = 20000


def identity_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return None
    # These reusable container addresses cannot establish cross-host identity.
    if ip.version == 4 and ipaddress.IPv4Address('172.17.0.0') <= ip <= ipaddress.IPv4Address('172.31.255.255'):
        return None
    return str(ip)


@dataclass
class Host:
    view: dict
    sources: set[str] = field(default_factory=set)
    shorts: set[str] = field(default_factory=set)
    fqdns: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    ad_keys: set[str] = field(default_factory=set)
    nat_names: set[str] = field(default_factory=set)
    nat_ips: set[str] = field(default_factory=set)
    search: list[str] = field(default_factory=list)

    def name(self, name: str, fqdn: str = '', domain: str = '') -> None:
        short, suffix = normalize_name(name)
        if LABEL.fullmatch(short) and short not in GENERIC:
            self.shorts.add(short)
            suffix = domain.strip().lower().rstrip('.') or suffix
            if '.' in suffix:
                fqdn = fqdn or f'{short}.{suffix}'
        fqdn = normalize_fqdn(fqdn or name)
        if fqdn and all(LABEL.fullmatch(part) for part in fqdn.split('.')):
            self.fqdns.add(fqdn)
            self.shorts.add(fqdn.partition('.')[0])
            self.domains.add(fqdn.partition('.')[2])

    def public(self) -> dict:
        return {**self.view, 'sources': sorted(self.sources), 'ips': sorted(self.ips, key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))))}


def load_hosts(db: Session) -> dict[int, Host]:
    hosts = {row.id: Host(dict(row._mapping)) for row in db.execute(select(
        Asset.id, Asset.name, Asset.fqdn, Asset.ip, Asset.last_seen,
    ).where(Asset.merged_into.is_(None)))}
    o = AssetObservation
    rows = db.execute(select(o.asset_id, o.source, o.source_key, o.name, o.fqdn, o.domain, o.ip, o.ips,
                             func.coalesce(o.extra['comment'].as_string(), '').label('comment'))
                      .join(Asset, Asset.id == o.asset_id).where(Asset.merged_into.is_(None), o.gone_at.is_(None)))
    for row in rows:
        h = hosts[row.asset_id]
        h.sources.add(row.source)
        h.search.extend([row.name, row.fqdn, row.ip, *(row.ips or [])])
        if row.source == 'ad':
            h.ad_keys.add(row.source_key)
        if SHARED.search(row.name):
            continue
        h.name(row.name, row.fqdn, row.domain)
        h.ips.update(ip for value in [row.ip, *(row.ips or [])] if (ip := identity_ip(value)))
        if row.source == 'rt' and (match := NAT.fullmatch((row.fqdn or row.name).strip())):
            target = match[1].lower().rstrip('.')
            h.nat_names.add(target)
            h.nat_ips.update(ip for match in INSIDE.finditer(row.comment) if (ip := identity_ip(match[1])))
    from api.modules.assets.services.topology import identity_exclusions
    excluded_ips, records = identity_exclusions(db)
    for h in hosts.values():
        h.ips.difference_update(excluded_ips)
        h.nat_ips.difference_update(excluded_ips)
    return {i: h for i, h in hosts.items() if i not in records and h.sources and not SHARED.search(h.view['name'])}


def suggestions(hosts: dict[int, Host], q: str = '') -> tuple[list[dict], bool]:
    index: dict[tuple[str, str], set[int]] = defaultdict(set)
    for i, h in hosts.items():
        for kind, values in [('fqdn', h.fqdns), ('name', h.shorts), ('ip', h.ips)]:
            for value in values:
                index[kind, value].add(i)
    needle = q.strip().casefold()
    selected = {i for i, h in hosts.items() if not needle or needle in ' '.join([
        h.view['name'], h.view['fqdn'], h.view['ip'], *h.search,
    ]).casefold()}
    pairs: dict[tuple[int, int], dict[tuple[str, str], None]] = {}
    limited = False

    def add(a: int, b: int, kind: str, value: str) -> None:
        nonlocal limited
        if a == b or not ({a, b} & selected):
            return
        pair = tuple(sorted((a, b)))
        if pair not in pairs and len(pairs) >= MAX_PAIRS:
            limited = True
            return
        pairs.setdefault(pair, {})[kind, value] = None

    for (kind, value), ids in sorted(index.items()):
        # Shared addresses/names are ambiguous; repeated exact FQDNs remain reviewable.
        if 2 <= len(ids) <= (8 if kind == 'fqdn' else 2):
            for a, b in combinations(sorted(ids), 2):
                add(a, b, kind, value)
    for i, h in hosts.items():
        nat_matches = []
        for kind, values, key in [('nat_name', h.nat_names, 'name'), ('nat_ip', h.nat_ips, 'ip')]:
            for value in values:
                lookup = 'fqdn' if kind == 'nat_name' and '.' in value else key
                candidates = index.get((lookup, value), set()) - {i}
                if len(candidates) == 1:
                    nat_matches.append((next(iter(candidates)), kind, value))
        if len({target for target, _, _ in nat_matches}) == 1:
            for target, kind, value in nat_matches:
                add(i, target, kind, value)
    result = []
    labels = {'fqdn': 'Одинаковый FQDN', 'name': 'Одинаковое имя хоста', 'ip': 'Общий IP',
              'nat_name': 'RackTables: NAT к хосту', 'nat_ip': 'RackTables: внутренний адрес NAT'}
    for (a, b), evidence in pairs.items():
        left, right = hosts[a], hosts[b]
        if left.ad_keys and right.ad_keys and left.ad_keys.isdisjoint(right.ad_keys):
            continue
        if left.domains and right.domains and left.domains.isdisjoint(right.domains):
            continue
        kinds = {kind for kind, _ in evidence}
        # One source with conflicting names and just an address is more likely address reuse.
        if kinds == {'ip'} and not (left.sources - right.sources or right.sources - left.sources):
            continue
        warnings = []
        if kinds == {'ip'}:
            warnings.append('Совпал только IP: проверьте, что адрес не был переиспользован.')
        if left.fqdns and right.fqdns and left.fqdns.isdisjoint(right.fqdns):
            warnings.append('FQDN различаются: проверьте переименование хоста.')
        strong = not warnings and (bool(kinds & {'fqdn', 'nat_name', 'nat_ip'}) or {'name', 'ip'} <= kinds)
        preferred = min((a, b), key=lambda i: ('ad' not in hosts[i].sources, not bool(hosts[i].fqdns), -len(hosts[i].sources), i))
        result.append({'left': left.public(), 'right': right.public(), 'preferred_id': preferred,
                       'confidence': 'high' if strong else 'review',
                       'reasons': [f'{labels[kind]}: {value}' for kind, value in evidence], 'warnings': warnings})
    result.sort(key=lambda p: (p['confidence'] != 'high', p['left']['name'].casefold(), p['left']['id'], p['right']['id']))
    return result, limited


def merge_suggestions(db: Session, q: str = '', limit: int = 50, offset: int = 0) -> dict:
    items, limited = suggestions(load_hosts(db), q)
    return {'items': items[offset:offset + limit], 'total': len(items), 'limited': limited}
