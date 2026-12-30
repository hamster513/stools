"""Passive Check Point policy analysis for one NAT publication and snapshot (IPv4).

Address and port sets are sorted, disjoint, inclusive intervals. We evaluate complete
port intervals together, retaining first-match order in every installed layer.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network, summarize_address_range
from itertools import pairwise
from typing import Any, NamedTuple

from api.modules.radar.paths import (
    port_ranges,
    public_source,
    publication_interfaces,
    transport_name,
)

RangeSet = tuple[tuple[int, int], ...]
IPV4 = ((0, 2**32 - 1),)
PORTS = ((1, 65535),)
MAX_PARTS = 4096
MAX_WORK = 200_000
ANALYSIS_VERSION = 3


class Match(NamedTuple):
    """Lower and upper bounds on a set. Negation reverses the bounds."""
    certain: RangeSet
    possible: RangeSet
    issues: tuple[str, ...] = ()


Record = dict[str, Any]
Applicable = dict[tuple[str, str | None], list[tuple[Record, Match, Match, list[str]]]]


def _exact(value: RangeSet) -> Match:
    return Match(value, value)


def _describe(ranges: RangeSet) -> tuple[list[str], list[str]]:
    if not ranges:
        return [], []
    included, excluded = _cidrs(ranges), _cidrs(_minus(PUBLIC, ranges))
    if len(excluded) < len(included):
        return ['0.0.0.0/0'], excluded
    return included, []


def _conditions(rule: Record, has_object_issue: bool) -> list[str]:
    issues = []
    if rule.get('enabled') is not True:
        issues.append('неизвестно, включено ли правило')
    names = {'identity': 'учётная запись', 'ingress_interface': 'входящий интерфейс',
             'egress_interface': 'исходящий интерфейс', 'time': 'время действия',
             'application': 'приложение', 'other': 'NetTrace не уточнил тип условия'}
    for condition in rule.get('conditions') or []:
        issues.append(names.get(condition.get('type'), 'неподдерживаемое условие'))
    # Only localise an incomplete rule to a cell when the catalogue explains it.
    codes = set(rule.get('incomplete_reasons') or [])
    if has_object_issue:
        codes -= {'unsupported_object', 'unresolved_reference'}
    if rule.get('conditions'):
        codes.discard('unsupported_condition')
    if 'unsupported_condition' in codes:
        issues.append('не получено описание условия')
    elif codes or (rule.get('complete') is not True and not rule.get('incomplete_reasons') and not issues):
        issues.append('неполное описание правила')
    return issues


class PolicyLimit(ValueError):
    pass


def _merge(intervals: Iterable[tuple[int, int]]) -> RangeSet:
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


def _network(raw: object) -> RangeSet:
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


def _cidrs(ranges: RangeSet) -> list[str]:
    return [str(net) for lo, hi in ranges for net in summarize_address_range(IPv4Address(lo), IPv4Address(hi))]


def _ports(field: object) -> RangeSet:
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
    def __init__(self, firewall: Record, interfaces: list[Record]) -> None:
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
        self.ordered = [p for p in self.layers.values() if p.get('kind') == 'ordered']
        self.rules: defaultdict[tuple[str, str | None], list[Record]] = defaultdict(list)
        self.labels: dict[str, Record] = {}
        self.object_values: dict[tuple[str, str | None], Match] = {}
        self.cells: dict[tuple[str, str, str | None], Match] = {}
        self.bad_order = len(self.layers) != len(firewall.get('policies', []))
        for r in firewall.get('rules', []):
            if not r.get('rule_id') or r.get('rule_id') in self.labels or r.get('policy_id') not in self.layers:
                self.bad_order = True
                continue
            self.rules[r['policy_id'], r.get('parent_rule_id')].append(r)
            self.labels[r['rule_id']] = {
                'rule_id': r['rule_id'], 'number': r.get('number'), 'name': r.get('name'),
                'policy_id': r['policy_id'],
                'action': r.get('action') if r.get('action') in ('allow', 'deny', 'reject', 'jump') else 'unknown',
                'layer': self.layers[r['policy_id']].get('name')}
        for rows in [self.ordered, *self.rules.values()]:
            positions = [r.get('position') for r in rows]
            if any(type(i) is not int or i < 1 for i in positions) or len(set(positions)) != len(positions):
                self.bad_order = True
            else:
                rows.sort(key=lambda r: r['position'])

    def _item(self, item: Record, proto: str | None, visited: set[str]) -> Match:
        universe = IPV4 if proto is None else PORTS
        if item.get('kind') == 'literal':
            if proto is None:
                return _exact(_network(item.get('value')))
            ports = port_ranges(str(item.get('value')))
            if ports is None or proto == 'other':
                return Match((), universe, ('не определён протокол или порт',))
            return _exact(_merge(ports))
        key = item.get('id')
        if item.get('kind') != 'ref' or not key or key not in self.objects:
            reason = 'тип объекта не поддерживается' if item.get('kind') == 'unsupported' else 'ссылка не разрешена'
            return Match((), universe, (reason,))
        if key in visited or len(visited) >= 48:
            return Match((), universe, ('цикл или слишком глубокая группа',))
        cache_key = key, proto
        if cache_key in self.object_values:
            return self.object_values[cache_key]
        obj = self.objects[key]
        if obj.get('in_cycle'):
            return Match((), universe, ('цикл в группе',))
        if obj.get('kind') != ('network' if proto is None else 'service'):
            return Match((), universe, ('неподходящий тип объекта',))
        if obj.get('type') == 'group' and isinstance(obj.get('members'), list):
            value = self._items(obj['members'], proto, visited | {key})
            if obj.get('complete') is not True:
                value = Match(value.certain, universe, (*value.issues, 'неполная группа'))
        elif obj.get('complete') is not True:
            value = Match((), universe, ('неполный объект',))
        elif proto is None and obj.get('type') in ('host', 'network', 'range'):
            value = _exact(_network(obj['value']))
        elif proto and obj.get('type') == 'service':
            transport = transport_name(obj.get('protocol'))
            if transport not in ('tcp', 'udp', 'ip', 'icmp', 'icmp6', 'sctp', 'gre', 'esp', 'ah') or (
                    proto == 'other' and transport not in ('tcp', 'udp', 'ip')):
                value = Match((), PORTS, ('протокол сервиса не определён однозначно',))
            elif transport not in (proto, 'ip'):
                value = _exact(())
            else:
                destination_ports = _ports(obj.get('destination_ports'))
                if _ports(obj.get('source_ports')) != PORTS:
                    value = Match((), destination_ports, ('ограничен исходный порт',))
                else:
                    value = _exact(destination_ports)
        else:
            value = Match((), universe, ('тип объекта не поддерживается',))
        self.object_values[cache_key] = value
        return value

    def _items(self, items: list[Record], proto: str | None, visited: set[str]) -> Match:
        certain: list[tuple[int, int]] = []
        possible: list[tuple[int, int]] = []
        issues: set[str] = set()
        for item in items:
            try:
                value = self._item(item, proto, visited)
            except PolicyLimit:
                raise
            except (TypeError, ValueError, KeyError, AttributeError):
                value = Match((), IPV4 if proto is None else PORTS, ('не удалось разобрать объект',))
            certain.extend(value.certain)
            possible.extend(value.possible)
            issues.update(value.issues)
            if max(len(certain), len(possible)) > MAX_PARTS * 2:
                certain, possible = list(_merge(certain)), list(_merge(possible))
        return Match(_merge(certain), _merge(possible), tuple(sorted(issues)))

    def _cell(self, rule: Record, field: str, proto: str | None = None) -> Match:
        key = rule['rule_id'], field, proto
        if key not in self.cells:
            cell = rule.get(field) or {}
            universe = IPV4 if proto is None else PORTS
            if type(cell.get('negated')) is not bool or type(cell.get('any')) is not bool:
                value = Match((), universe, ('не определены охват или отрицание',))
            elif cell['any']:
                value = _exact(universe) if cell.get('complete') is not False else Match((), universe, ('неполный охват',))
            elif not isinstance(cell.get('items'), list) or not cell['items'] and (
                    cell.get('complete') is not True or rule.get('complete') is not True):
                value = Match((), universe, ('нет полного списка объектов',))
            else:
                value = self._items(cell['items'], proto, set())
                if cell.get('complete') is False:
                    value = Match(value.certain, universe, (*value.issues, 'неполный список объектов'))
            if cell.get('negated') is True:
                value = Match(_minus(universe, value.possible), _minus(universe, value.certain), value.issues)
            self.cells[key] = value
        return self.cells[key]

    def ingress(self, pub: Record) -> Record:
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

    def publication_access(self, pub: Record, nat_rule: Record | None) -> Record:
        meta = self.firewall.get('rules_meta') or {}
        result: Record = {
            'status': 'unknown', 'reason': '', 'segments': [], 'analysis_version': ANALYSIS_VERSION,
            **self.ingress(pub), 'package': (meta.get('policy_source') or {}).get('name'),
            'snapshot_id': (meta.get('snapshot') or {}).get('id'),
            'collected_at': (meta.get('snapshot') or {}).get('collected_at'),
        }
        status = self.firewall.get('status') or ''
        if status != 'ok':
            result['reason'] = {'no_scope': 'У ключа нет права firewall:read.',
                                'no_snapshot': 'Нет снимка политики.',
                                'unsupported_platform': 'Экспорт политики этой платформы не поддерживается.'}.get(
                                    status, 'Выгрузка политики firewall недоступна.')
            return result
        # A missing rule export must not turn into a platform-default deny.
        if 'rule_details_not_collected' in (meta.get('incomplete_reasons') or []):
            result['reason'] = 'NetTrace не собрал данные правил firewall.'
            return result
        if (self.bad_order or not self.ordered
                or any(p.get('kind') not in ('ordered', 'inline') for p in self.layers.values())):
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
        proto = transport_name(pub.get('protocol'))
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
            result['reason'] = 'Для спорных источников возможны и разрешение, и запрет.'
        elif len(states) == 1:
            result['status'] = states.pop()
        else:
            result.update(status='subset', reason='Решения различаются по сервисам.')
        return result

    def _segments(self, dest: int, proto: str, ports: RangeSet,
                  sources: RangeSet, budget: list[int]) -> list[Record]:
        destination = ((dest, dest),)
        boundaries = {v for lo, hi in ports for v in (lo, hi + 1)}
        applicable: Applicable = {}
        for key, rows in self.rules.items():
            relevant = []
            for rule in rows:
                if rule.get('enabled') is False:
                    continue
                dst = self._cell(rule, 'destination')
                if not _intersect(destination, dst.possible):
                    continue
                service = self._cell(rule, 'service', proto)
                parts = _intersect(ports, service.possible)
                if not parts:
                    continue
                for lo, hi in (*parts, *_intersect(ports, service.certain)):
                    boundaries.update((lo, hi + 1))
                if len(boundaries) > MAX_PARTS:
                    raise PolicyLimit
                src = self._cell(rule, 'source')
                issues = _conditions(rule, bool(src.issues or dst.issues or service.issues))
                if not _intersect(destination, dst.certain):
                    issues.append('назначение — ' + ', '.join(dst.issues))
                relevant.append((rule, src, service, issues))
            applicable[key] = relevant
        segments: list[tuple[Record, int, int]] = []
        for lo, end in pairwise(sorted(boundaries)):
            if not _intersect(((lo, lo),), ports):
                continue
            evidence: dict[str, None] = {}
            reasons: list[str] = []
            uncertainties: list[tuple[RangeSet, str]] = []
            allowed = sources
            blocked: RangeSet = ()
            for i, layer in enumerate(self.ordered):
                if not allowed:
                    break
                allowed, denied = self._layer(layer['id'], None, allowed, applicable, lo, i, evidence,
                                              reasons, uncertainties, budget, ())
                blocked = _merge((*blocked, *denied))
            if not sources:
                reasons.append('В источниках NAT нет общедоступных IPv4-адресов.')
            disputed = _intersect(allowed, blocked)
            confirmed = _minus(allowed, blocked)
            if disputed:
                state = 'unknown'
                reasons[:0] = [note for ranges, note in uncertainties if _intersect(ranges, disputed)]
            elif not allowed:
                state = 'blocked'
            else:
                state = 'all' if allowed == PUBLIC else 'subset'
            includes, excludes = _describe(confirmed)
            uncertain, exceptions = _describe(disputed)
            if len(includes) + len(excludes) + len(uncertain) + len(exceptions) > 512 or len(evidence) > 512:
                raise PolicyLimit
            segment = {'protocol': proto, 'status': state, 'sources': includes, 'exclusions': excludes,
                       'uncertain_sources': uncertain, 'uncertain_exclusions': exceptions,
                       'rule_ids': list(evidence), 'reasons': list(dict.fromkeys(reasons)),
                       'rules': [self.labels[r] for r in evidence]}
            if segments and segments[-1][0] == segment and segments[-1][2] + 1 == lo:
                segments[-1] = segment, segments[-1][1], end - 1
            else:
                segments.append((segment, lo, end - 1))
            if len(segments) > 256:
                raise PolicyLimit
        return [{**row, 'ports': '—' if proto == 'other' else str(lo) if lo == hi else f'{lo}-{hi}'}
                for row, lo, hi in segments]

    def _layer(self, lid: str, parent: str | None, incoming: RangeSet, applicable: Applicable, port: int,
               ordered_index: int, evidence: dict[str, None], reasons: list[str],
               uncertainties: list[tuple[RangeSet, str]], budget: list[int],
               path: tuple[str, ...]) -> tuple[RangeSet, RangeSet]:
        """Union possible decisions. Only a *certain* first match removes a source from fall-through."""
        if lid in path or len(path) >= 32:
            raise PolicyLimit
        remaining = incoming
        allowed: list[tuple[int, int]] = []
        blocked: list[tuple[int, int]] = []
        point = ((port, port),)
        for rule, src, service, issues in applicable.get((lid, parent), ()):
            if not remaining:
                break
            budget[0] -= 1 + len(remaining) + len(src.possible) + len(service.possible)
            if budget[0] < 0:
                raise PolicyLimit
            if not _intersect(point, service.possible):
                continue
            matched = _intersect(remaining, src.possible)
            if not matched:
                continue
            rid = rule['rule_id']
            evidence[rid] = None
            details = list(issues)
            if not _intersect(point, service.certain):
                details.append('сервис — ' + ', '.join(service.issues))
            certain = () if details else _intersect(matched, src.certain)
            remaining = _minus(remaining, certain)
            if _minus(matched, src.certain):
                details.append('источник — ' + ', '.join(src.issues))
            action = rule.get('action')
            target = rule.get('target_policy_id')
            ambiguous = _minus(matched, certain)
            if action == 'allow':
                allowed.extend(matched)
            elif action in ('deny', 'reject'):
                blocked.extend(matched)
            elif (action == 'jump' and target and self.layers.get(target, {}).get('kind') == 'inline'
                  and 'inline_layer_not_collected' not in (rule.get('incomplete_reasons') or [])):
                yes, no = self._layer(target, rid, matched, applicable, port, ordered_index,
                                      evidence, reasons, uncertainties, budget, (*path, lid))
                allowed.extend(yes)
                blocked.extend(no)
            else:
                allowed.extend(matched)
                blocked.extend(matched)
                ambiguous = matched
                details.append('нет вложенного слоя' if action == 'jump' else 'действие не определено')
            if ambiguous:
                number = rule.get('number') or rule.get('position')
                uncertainties.append((ambiguous, f'Правило №{number} — {", ".join(dict.fromkeys(details))}.'))
        if remaining:
            layer = self.layers[lid]
            name = layer.get('name') or lid
            blocked.extend(remaining)
            if (not ordered_index and layer.get('default_action') == 'deny'
                    and layer.get('default_action_source') == 'platform_default'):
                reasons.append(f'По умолчанию в слое «{name}» действует запрет по модели NetTrace.')
            else:
                allowed.extend(remaining)
                uncertainties.append((remaining, f'Действие по умолчанию слоя «{name}» не подтверждено.'))
        return _merge(allowed), _merge(blocked)
