"""Passive Check Point policy analysis for one NAT publication and snapshot (IPv4).

Address and port sets are sorted, disjoint, inclusive intervals. We evaluate complete
port intervals together, retaining first-match order in every installed layer.
"""
from __future__ import annotations

from collections import defaultdict
from ipaddress import IPv4Address, IPv4Network, summarize_address_range
from itertools import pairwise

from api.modules.radar.paths import port_ranges, public_source, publication_interfaces

RangeSet = tuple[tuple[int, int], ...]
IPV4 = ((0, 2**32 - 1),)
PORTS = ((1, 65535),)
MAX_PARTS = 4096
MAX_WORK = 200_000


class PolicyLimit(ValueError):
    pass


def _merge(intervals) -> RangeSet:
    result: list[tuple[int, int]] = []
    for lo, hi in sorted(intervals):
        if result and lo <= result[-1][1] + 1:
            result[-1] = result[-1][0], max(result[-1][1], hi)
        else:
            result.append((lo, hi))
    if len(result) > MAX_PARTS:
        raise PolicyLimit
    return tuple(result)


def _intersect(a: RangeSet, b: RangeSet) -> RangeSet:
    i = j = 0
    result = []
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            result.append((lo, hi))
        if a[i][1] <= b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(result)


def _minus(a: RangeSet, b: RangeSet) -> RangeSet:
    result = []
    j = 0
    for lo, hi in a:
        while j < len(b) and b[j][1] < lo:
            j += 1
        k = j
        while k < len(b) and b[k][0] <= hi:
            if b[k][0] > lo:
                result.append((lo, b[k][0] - 1))
            lo = max(lo, b[k][1] + 1)
            if lo > hi:
                break
            k += 1
        j = k
        if lo <= hi:
            result.append((lo, hi))
    return tuple(result)


def _network(raw) -> RangeSet:
    if not isinstance(raw, str):
        raise TypeError
    if '-' in raw:
        first, last = raw.split('-', 1)
        lo, hi = int(IPv4Address(first.strip())), int(IPv4Address(last.strip()))
        if lo > hi:
            raise ValueError
        return ((lo, hi),)
    net = IPv4Network(raw.strip(), strict=False)
    return ((int(net.network_address), int(net.broadcast_address)),)


# Boundaries of special-use IPv4 blocks, including the globally reachable exceptions.
# public_source chooses the actual classification, shared with the path-check UI.
def _public_space() -> RangeSet:
    boundaries = {0, 2**32}
    for cidr in ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
                 '172.16.0.0/12', '192.0.0.0/24', '192.0.0.0/29', '192.0.0.8', '192.0.0.9',
                 '192.0.0.10', '192.0.0.170/31', '192.0.2.0/24', '192.88.99.0/24', '192.88.99.2',
                 '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
                 '224.0.0.0/4', '240.0.0.0/4'):
        lo, hi = _network(cidr)[0]
        boundaries.update((lo, hi + 1))
    edges = sorted(boundaries)
    return _merge((lo, end - 1) for lo, end in pairwise(edges)
                  if public_source(str(IPv4Address(lo))))


PUBLIC = _public_space()


def _cidrs(ranges):
    return [str(net) for lo, hi in ranges for net in summarize_address_range(IPv4Address(lo), IPv4Address(hi))]


def _ports(field):
    if not isinstance(field, dict):
        raise TypeError
    if field.get('any') is True:
        return PORTS
    raw = field.get('ranges')
    if field.get('any') is not False or not isinstance(raw, list):
        raise ValueError
    if any(not isinstance(pair, list) or len(pair) != 2 or any(type(x) is not int for x in pair)
           or not 1 <= pair[0] <= pair[1] <= 65535 for pair in raw):
        raise ValueError
    return _merge(raw)


class FirewallPolicy:
    """Build the object and layer indexes once per NetTrace device."""
    def __init__(self, firewall, interfaces):
        self.firewall = firewall
        self.interfaces = interfaces
        self.interface_networks = []
        for interface in interfaces:
            if not isinstance(interface, dict) or not interface.get('name'):
                continue
            address = interface.get('ip')
            network = interface.get('network')
            if not network and address and interface.get('subnet'):
                network = f"{address}/{interface['subnet']}"
            try:
                subnet = IPv4Network(network or address, strict=False)
            except (ValueError, TypeError):
                continue
            self.interface_networks.append((subnet, interface['name'], interface.get('zone_class')))
        self.objects = {o['id']: o for o in firewall.get('objects', []) if o.get('id')}
        self.layers = {p['id']: p for p in firewall.get('policies', []) if p.get('id')}
        self.ordered = sorted((p for p in self.layers.values() if p.get('kind') == 'ordered'),
                              key=lambda p: p.get('position') or 0)
        self.rules = defaultdict(list)
        self.labels = {}
        self.object_values = {}
        self.cells = {}
        self.bad_order = len(self.layers) != len(firewall.get('policies', []))
        for r in firewall.get('rules', []):
            if not r.get('rule_id') or r.get('rule_id') in self.labels or r.get('policy_id') not in self.layers:
                self.bad_order = True
                continue
            self.rules[r['policy_id'], r.get('parent_rule_id')].append(r)
            self.labels[r['rule_id']] = {
                'rule_id': r['rule_id'], 'number': r.get('number'), 'name': r.get('name'),
                'policy_id': r['policy_id'], 'layer': self.layers[r['policy_id']].get('name')}
        for rows in [self.ordered, *self.rules.values()]:
            rows.sort(key=lambda r: r.get('position') or 0)
            positions = [r.get('position') for r in rows]
            if any(type(i) is not int or i < 1 for i in positions) or len(set(positions)) != len(positions):
                self.bad_order = True

    def _item(self, item, proto, visited, destination_ports_only):
        """Resolve an address cell (proto=None) or a destination-port cell for one protocol."""
        if item.get('kind') == 'literal':
            if proto is None:
                return _network(item.get('value'))
            ports = port_ranges(str(item.get('value')))
            if ports is None or proto == 'other':
                raise ValueError
            return _merge(ports)
        key = item.get('id')
        if item.get('kind') != 'ref' or not key or key in visited or len(visited) >= 48:
            raise ValueError
        cache_key = key, proto, destination_ports_only
        if cache_key in self.object_values:
            value = self.object_values[cache_key]
            if value is None:
                raise ValueError
            return value
        obj = self.objects.get(key) or {}
        try:
            if (obj.get('kind') != ('network' if proto is None else 'service')
                    or obj.get('complete') is not True or obj.get('in_cycle')):
                raise ValueError
            if obj.get('type') == 'group' and isinstance(obj.get('members'), list):
                value = self._items(obj['members'], proto, visited | {key}, destination_ports_only)
            elif proto is None and obj.get('type') in ('host', 'network', 'range'):
                value = _network(obj['value'])
            elif proto and obj.get('type') == 'service':
                transport = obj.get('protocol')
                if not transport:
                    raise ValueError
                if proto == 'other' and transport not in ('tcp', 'udp', 'ip'):
                    raise ValueError
                if transport not in (proto, 'ip'):
                    value = ()
                elif not destination_ports_only and _ports(obj.get('source_ports')) != PORTS:
                    raise ValueError
                else:
                    value = _ports(obj.get('destination_ports'))
            else:
                raise ValueError
        except (TypeError, ValueError, KeyError):
            self.object_values[cache_key] = None
            raise
        self.object_values[cache_key] = value
        return value

    def _items(self, items, proto, visited, destination_ports_only):
        ranges = []
        for item in items:
            ranges.extend(self._item(item, proto, visited, destination_ports_only))
            if len(ranges) > MAX_PARTS * 2:
                ranges = list(_merge(ranges))
        return _merge(ranges)

    def _cell(self, rule, field, proto=None, *, destination_ports_only=False):
        key = rule['rule_id'], field, proto, destination_ports_only
        if key not in self.cells:
            cell = rule.get(field) or {}
            universe = IPV4 if proto is None else PORTS
            try:
                if type(cell.get('negated')) is not bool or type(cell.get('any')) is not bool:
                    raise ValueError
                value = universe if cell['any'] else self._items(cell['items'], proto, set(), destination_ports_only)
                self.cells[key] = _minus(universe, value) if cell['negated'] else value
            except (ValueError, KeyError, TypeError):
                self.cells[key] = None
        return self.cells[key]

    def ingress(self, pub):
        """Topology evidence only. Even a unique ingress does not prove a route."""
        if pub.get('ingress_interface'):
            candidates = publication_interfaces(pub, self.interfaces)
            entrances = sorted(n for n, zone in candidates.items() if zone == 'internet')
            return {'ingress_status': 'explicit' if entrances else 'unknown', 'interfaces': entrances}
        try:
            address = IPv4Address(pub.get('external'))
            matches = [(name, zone) for net, name, zone in self.interface_networks if address in net]
        except (ValueError, TypeError):
            matches = []
        entrances = sorted({name for name, _ in matches}) if all(z == 'internet' for _, z in matches) else []
        status = 'ambiguous' if len(entrances) > 1 else 'inferred' if entrances else 'unknown'
        return {'ingress_status': status, 'interfaces': entrances}

    def publication_access(self, pub, nat_rule):
        meta = self.firewall.get('rules_meta') or {}
        result = {'status': 'unknown', 'reason': '', 'segments': [], **self.ingress(pub),
                  'package': (meta.get('policy_source') or {}).get('name'),
                  'snapshot_id': (meta.get('snapshot') or {}).get('id'),
                  'collected_at': (meta.get('snapshot') or {}).get('collected_at')}
        status = self.firewall.get('status')
        if status != 'ok':
            result['reason'] = {'no_scope': 'У ключа нет права firewall:read.',
                                'no_snapshot': 'Нет снимка политики.',
                                'unsupported_platform': 'Экспорт политики этой платформы не поддерживается.'}.get(
                                    status, 'Выгрузка политики firewall недоступна.')
            return result
        # A missing rule export must not turn into a platform-default deny.
        if 'rule_details_not_collected' in (meta.get('incomplete_reasons') or []) and not self.rules:
            result['reason'] = 'NetTrace не собрал данные правил firewall.'
            return result
        if self.bad_order or not self.ordered:
            result['reason'] = 'Отсутствует однозначный порядок слоёв или правил.'
            return result
        original_src = ((nat_rule or {}).get('source') or {}).get('original') or {}
        sides = [(party or {}).get(side) for party in [(nat_rule or {}).get('source'), (nat_rule or {}).get('destination')]
                 for side in ('original', 'translated')]
        if any(not s or s.get('resolved') is not True or s.get('truncated') is not False for s in sides):
            result['reason'] = 'Стороны правила NAT неполны или правило отсутствует.'
            return result
        ports = port_ranges(pub.get('ports'))
        if ports and len(ports) >= 64:
            result['reason'] = 'Экспорт NAT может обрезать список портов на 64 элементах.'
            return result
        proto = pub.get('protocol')
        if not ports or proto not in ('tcp', 'udp', 'any'):
            result['reason'] = 'Протокол или внешний порт публикации не определён.'
            return result
        try:
            destination = int(IPv4Address(pub['external']))
            if str(original_src.get('value')).lower() == 'any':
                sources = PUBLIC
            elif original_src.get('addresses'):
                sources = _intersect(PUBLIC, _merge(r for a in original_src['addresses'] for r in _network(a)))
            else:
                raise ValueError
            budget = [MAX_WORK]
            for transport in (('tcp', 'udp', 'other') if proto == 'any' else (proto,)):
                if transport == 'other' and _merge(ports) != PORTS:
                    continue
                result['segments'].extend(self._segments(destination, transport, _merge(ports), sources, budget))
        except (ValueError, KeyError, TypeError) as exc:
            result['segments'] = []
            result['reason'] = ('Превышен предел сложности анализа политики.' if isinstance(exc, PolicyLimit)
                                else 'Не удалось однозначно определить адреса или структуру политики.')
            return result
        states = {seg['status'] for seg in result['segments']}
        if 'unknown' in states:
            result['reason'] = 'Один или несколько сервисов требуют уточнения.'
        elif len(states) == 1:
            result['status'] = states.pop()
        else:
            result.update(status='subset', reason='Решения различаются по сервисам.')
        return result

    def _segments(self, dest, proto, ports, sources, budget):
        boundaries = set()
        applicable = {}
        for key, rows in self.rules.items():
            relevant = []
            for rule in rows:
                if rule.get('enabled') is False:
                    continue
                dst = self._cell(rule, 'destination')
                if dst is not None and not _intersect(((dest, dest),), dst):
                    continue
                service = self._cell(rule, 'service', proto)
                possible_ports = service
                if service is None and (rule.get('service') or {}).get('negated') is False:
                    possible_ports = self._cell(rule, 'service', proto, destination_ports_only=True)
                parts = ports if possible_ports is None else _intersect(ports, possible_ports)
                if not parts:
                    continue
                for lo, hi in parts:
                    boundaries.update((lo, hi + 1))
                relevant.append((rule, dst, service, parts))
            applicable[key] = relevant
        boundaries.update(v for lo, hi in ports for v in (lo, hi + 1))
        if len(boundaries) > MAX_PARTS:
            raise PolicyLimit
        edges = sorted(boundaries)
        segments = []
        for lo, end in pairwise(edges):
            if not _intersect(((lo, lo),), ports):
                continue
            evidence: dict[str, None] = {}
            reasons: set[str] = set()
            uncertainties: set[str] = set()
            allowed = sources
            for i, layer in enumerate(self.ordered):
                if not allowed:
                    break
                allowed = self._layer(layer['id'], None, allowed, applicable, lo, i, evidence, reasons, uncertainties, budget, ())
            if not sources:
                reasons.add('В источниках NAT нет общедоступных IPv4-адресов.')
            if uncertainties:
                state = 'unknown'
            elif not allowed:
                state = 'blocked'
            else:
                state = 'all' if allowed == PUBLIC else 'subset'
            includes, excludes = [], []
            if allowed and not uncertainties:
                includes, excludes = _cidrs(allowed), _cidrs(_minus(PUBLIC, allowed))
                if len(excludes) < len(includes):
                    includes = ['0.0.0.0/0']
                else:
                    excludes = []
            if len(includes) + len(excludes) > 512 or len(evidence) > 512:
                raise PolicyLimit
            segment = {'protocol': proto if proto != 'other' else 'other', 'status': state, 'sources': includes,
                       'exclusions': excludes, 'rule_ids': list(evidence), 'reasons': sorted(uncertainties | reasons),
                       'rules': [self.labels[r] for r in evidence]}
            if segments and segments[-1][0] == segment and segments[-1][2] + 1 == lo:
                segments[-1] = segment, segments[-1][1], end - 1
            else:
                segments.append((segment, lo, end - 1))
            if len(segments) > 256:
                raise PolicyLimit
        return [{**row, 'ports': '—' if proto == 'other' else str(lo) if lo == hi else f'{lo}-{hi}'}
                for row, lo, hi in segments]

    def _layer(self, lid, parent, incoming, applicable, port, ordered_index, evidence, reasons, uncertainties, budget, path):
        if lid in path or len(path) >= 32:
            raise PolicyLimit
        remaining = incoming
        allowed = []
        for rule, dst, service, parts in applicable.get((lid, parent), ()):
            if not remaining:
                break
            budget[0] -= 1 + len(remaining)
            if budget[0] < 0:
                raise PolicyLimit
            if not _intersect(((port, port),), parts):
                continue
            src = self._cell(rule, 'source')
            matched = remaining if src is None else _intersect(remaining, src)
            if not matched:
                continue
            rid = rule['rule_id']
            evidence[rid] = None
            remaining = _minus(remaining, matched)
            action = rule.get('action')
            if (rule.get('enabled') is not True or rule.get('complete') is not True or rule.get('conditions')
                    or any(v is None for v in (src, dst, service)) or action not in ('jump', 'allow', 'deny', 'reject')):
                details = list(rule.get('incomplete_reasons') or [])
                details.extend(c.get('type') for c in rule.get('conditions') or [] if c.get('type'))
                if rule.get('enabled') is None:
                    details.append('неизвестно, включено ли правило')
                if dst is None or src is None:
                    details.append('не разрешены адресные объекты или отрицания')
                if service is None:
                    details.append('не определён сервис или требуется исходный порт')
                limitation = ', '.join(details) or 'неизвестное действие'
                uncertainties.add(f'Правило {rule.get("number") or rid}: {limitation}.')
            elif action == 'allow':
                allowed.extend(matched)
            elif action == 'jump':
                target = rule.get('target_policy_id')
                if self.layers.get(target, {}).get('kind') != 'inline':
                    uncertainties.add('Не получен вложенный слой.')
                else:
                    allowed.extend(self._layer(target, rid, matched, applicable, port, ordered_index,
                                               evidence, reasons, uncertainties, budget, (*path, lid)))
        if remaining:
            layer = self.layers[lid]
            name = layer.get('name') or lid
            if layer.get('default_action') == 'deny' and layer.get('default_action_source') == 'platform_default':
                if ordered_index:
                    uncertainties.add(f'Действие по умолчанию слоя {name} принято по модели NetTrace.')
                else:
                    reasons.add(f'Запрет по умолчанию слоя {name} по модели NetTrace (platform_default).')
            else:
                uncertainties.add(f'Действие по умолчанию слоя {name} неизвестно.')
        return _merge(allowed)
