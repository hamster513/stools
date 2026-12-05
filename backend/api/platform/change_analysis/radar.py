"""Comparable facts from immutable Radar imports and NetTrace device inventories."""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from ipaddress import ip_address, ip_interface

from sqlalchemy import func, select

from api.modules.radar.destinations import _address
from api.modules.radar.models import NettraceDevice
from api.modules.radar.nettrace_client import NettraceError, snapshot_set
from api.modules.radar.paths import port_ranges
from api.modules.radar.snapshot_document import snapshot_document


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def _bounded(value, limit=180):
    return value if len(value) <= limit else f'{value[:limit - 18]}…#{_digest(value)}'


def _host(value):
    if not isinstance(value, str) or len(value) > 254:
        return ''
    try:
        return str(ip_address(value))
    except ValueError:
        name = value.lower().rstrip('.')
        if name and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                        for label in name.split('.')):
            return name
        return ''


def _alias(host):
    try:
        addr = ip_address(host)
    except ValueError:
        name = _host(host)
        return [f'host:{name}'] if '.' in name else []
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local:
        return []
    return [f'ip:{addr}']


def aliases_for_field(source, key, value):
    if not isinstance(value, dict):
        return []
    if source == 'nginx' and key.startswith('Назначение '):
        return _alias(value.get('адрес', ''))
    if source == 'nettrace' and key.startswith('NAT '):
        return [a for a in _alias(value.get('внутренний адрес', '')) if a.startswith('ip:')]
    return []


def _strings(values):
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError
    return values


def _summary(values):
    values = sorted(set(values))
    if len(values) > 16:
        return [*values[:16], f'Ещё {len(values)-16} · #{_digest(chr(0).join(values[16:]))}']
    return values


def _location(raw):
    if raw == '(server)':
        return raw
    path = raw.split('?', 1)[0].split('#', 1)[0]
    if re.fullmatch(r'(?:(?:=|\^~) )?(?:/|@)[\w./-]*', path) and all(len(s) <= 32 for s in path.split('/')):
        return _bounded(path, 90)
    return f'шаблон #{_digest(raw)}'


def _name(raw):
    if raw in ('', '_'):
        return '(без имени)' if not raw else raw
    name = raw.lower().rstrip('.')
    if re.fullmatch(r'[a-z0-9_*.-]{1,253}', name):
        return name
    return f'шаблон #{_digest(raw)}'


def _listener(raw):
    parts = raw.split()
    if not parts:
        raise ValueError
    bind = parts[0]
    if not re.fullmatch(r'[a-zA-Z0-9.:[\]*_-]{1,253}', bind):
        bind = f'сокет #{_digest(bind)}'
    flags = sorted(set(parts[1:]) & {'ssl', 'udp', 'quic', 'default_server', 'http2', 'proxy_protocol'})
    return ' '.join([bind, *flags])


class _NginxFields(dict):
    """Scope metadata is kept in memory and is never included in event values."""

    def __init__(self, complete):
        super().__init__()
        self.complete = complete
        self.witnesses = {}

    def witness(self, key, nodes, value):
        # File and line distinguish an observed directive from another member of a partial list.
        if key in self.witnesses or len(nodes) != 1:
            self.witnesses[key] = None
            return
        node = nodes[0]
        if isinstance(node.get('file'), str) and type(node.get('line')) is int:
            self.witnesses[key] = (node['file'], node['line'], value)
        else:
            self.witnesses[key] = None


def comparable_fields(source, old, new):
    if source == 'nginx' and not (old.complete and new.complete):
        for key in sorted(old.witnesses.keys() & new.witnesses.keys()):
            left, right = old.witnesses[key], new.witnesses[key]
            if left and right and left[:2] == right[:2]:
                yield key, left[2], right[2]
    else:
        for key in sorted(old.keys() | new.keys()):
            yield key, old.get(key), new.get(key)


def _nginx_fields(sites, stream, complete):
    fields = _NginxFields(complete)
    variants = defaultdict(set)
    addresses = {}
    for site in sites:
        listeners = _summary(_listener(raw) for raw in _strings(site['listen']))
        listens = _bounded(', '.join(listeners) or 'по умолчанию')
        names = [] if stream else [_name(n) for n in _strings(site['names'])]
        primary = listens if stream else next(iter(names), '(без имени)')
        key = _bounded(f'{"stream" if stream else "vhost"} {primary}')
        variants[key].add(_bounded(', '.join(_summary(names)) + ' · listen ' + listens))
        if not stream:
            directives = [n for n in site.get('settings', []) if n.get('name') == 'listen']
            fields.witness(key, directives if len(listeners) == 1 else [], {'listen': listens})
        routes = [site] if stream else site['routes']
        if not isinstance(routes, list) or not routes:
            raise ValueError
        for route in routes:
            location = 'stream' if stream else ' › '.join(_location(raw) for raw in
                                                         [*_strings(route['parents']), route['match']])
            route_name = f'{primary} · {location}'
            action = 'proxy' if stream else route['action']
            if action not in ('proxy', 'return', 'static', 'status', 'unknown'):
                raise ValueError
            route_key = _bounded(f'Маршрут {route_name}')
            variants[route_key].add(f'{action} · listen {listens}')
            if not stream:
                names = {'return', 'root', 'alias', 'proxy_pass', 'grpc_pass', 'fastcgi_pass', 'uwsgi_pass', 'scgi_pass'}
                directives = [n for n in route.get('settings', []) if n.get('name') in names]
                if len(directives) == 1:
                    fields.witness(route_key, directives, {'директива': directives[0]['name']})
                else:
                    fields.witness(route_key, [], None)
            targets = route['targets']
            if not isinstance(targets, list):
                raise TypeError
            for target in targets:
                if type(target['dynamic']) is not bool or not isinstance(target['address'], str):
                    raise ValueError
                if target['dynamic']:
                    host = 'динамический адрес'
                else:
                    address = _address(target)
                    if address and address.startswith('unix:'):
                        host = f'локальный сокет #{_digest(address)}'
                    else:
                        host = _host(address)
                        if not host:
                            raise ValueError
                port = target['port']
                if port is not None and (type(port) is not int or not 1 <= port <= 65535):
                    raise ValueError
                scheme = route['destination'].partition('://')[0].lower()
                scheme = scheme if scheme in ('http', 'https', 'grpc', 'grpcs') else 'tcp'
                flags = sorted(set(target['parameters'].split()) & {'down', 'backup', 'resolve'})
                key = _bounded(f'Назначение {route_name} → {host}')
                addresses[key] = host
                fields.witness(key, [target] if not target['dynamic'] and port is not None else [],
                               {'адрес': host, 'протокол': scheme, 'порт': port})
                variants[key].add(' '.join([scheme, str(port or 'без порта'), *flags, '· listen', listens]))
    fields.update({key: {'адрес': addresses[key], 'варианты': _summary(values)} if key in addresses else _summary(values)
                   for key, values in variants.items()})
    return fields


def _nginx(snapshot):
    try:
        doc = snapshot_document(snapshot)
        if not isinstance(doc['servers'], list):
            return
        complete = (doc.get('wallarm') or {}).get('includes_complete') is True
        owner = _host(doc['hostname'])
        if not owner:
            return
        contexts = doc.get('http_contexts')
        has_http = bool(doc['servers']) or (isinstance(contexts, list) and bool(contexts))
    except (TypeError, AttributeError, KeyError, ValueError):
        return
    for stream in (False, True):
        try:
            if stream:
                sites = doc['streams']
                if not isinstance(sites, list) or not (sites or any(
                    n.get('name') == 'stream' and n.get('block') and n.get('depth') == 0
                    for src in doc['sources'] for n in src['directives']
                )):
                    continue
            elif has_http:
                sites = doc['servers']
            else:
                continue
            if not complete and not sites:
                continue
            fields = _nginx_fields(sites, stream, complete)
        except (TypeError, AttributeError, KeyError, ValueError):
            continue
        suffix = ':stream' if stream else ''
        yield f'nginx:{snapshot.server_id}{suffix}', owner, _alias(owner), fields


def _nat_address(raw):
    if not isinstance(raw, str):
        raise TypeError
    try:
        addr = ip_interface(raw)
    except ValueError:
        if '-' in raw:
            first, _, last = raw.partition('-')
            try:
                lo, hi = ip_address(first.strip()), ip_address(last.strip())
                if lo.version == hi.version and int(lo) <= int(hi):
                    return f'{lo}-{hi}'
            except ValueError:
                pass
        host = _host(raw)
        if not host:
            raise ValueError from None
        return host
    return str(addr.ip) if addr.network.prefixlen == addr.max_prefixlen else str(addr.network)


def _truncated(row):
    return any(v is True for k, v in row.items() if k == 'truncated' or k.endswith('_truncated'))


def _nat_fields(doc, policy):
    meta, pubs = doc['publications_meta'], doc['publications']
    if (not isinstance(pubs, list) or meta['status'] != 'ok' or _truncated(meta) or meta.get('complete') is False
            or meta['snapshot']['id'] != policy or type(meta['total']) is not int or meta['total'] != len(pubs)):
        raise ValueError
    groups = defaultdict(set)
    for pub in pubs:
        if _truncated(pub):
            raise ValueError
        endpoint = _nat_address(pub['external']), _nat_address(pub['internal'])
        proto, kind = pub['protocol'].lower(), pub.get('kind', '').lower()
        if not re.fullmatch(r'[a-z0-9_-]{1,24}', proto) or not re.fullmatch(r'[a-z0-9_-]{0,32}', kind):
            raise ValueError
        ranges = port_ranges(pub['ports'])
        if not ranges:
            raise ValueError
        merged = []
        for lo, hi in sorted(ranges):
            if merged and lo <= merged[-1][1] + 1:
                merged[-1] = merged[-1][0], max(hi, merged[-1][1])
            else:
                merged.append((lo, hi))
        ports = ','.join(str(lo) if lo == hi else f'{lo}-{hi}' for lo, hi in merged)
        groups[endpoint].add(_bounded(f'{proto} {ports} {kind}'.strip()))
    return {_bounded(f'NAT {ext} → {internal}'): {'внешний адрес': ext, 'внутренний адрес': internal,
                                                    'варианты': _summary(values)}
            for (ext, internal), values in groups.items()}


def _nettrace(db, snapshot):
    try:
        manifest = snapshot_set(snapshot.snapshot_set)
        if manifest['id'] != snapshot.snapshot_set_id:
            return
        policies = {e['device']['id']: e['policy_snapshot']['id'] for e in manifest['devices'] if e['policy_snapshot']}
    except (NettraceError, KeyError, TypeError):
        return
    count = func.count().over(partition_by=NettraceDevice.device_id)
    query = select(NettraceDevice, count).where(NettraceDevice.snapshot_id == snapshot.id).limit(1001)
    for device, copies in db.execute(query.execution_options(yield_per=4)):
        try:
            policy = policies.get(device.device_id)
            if copies != 1 or not policy or device.document['device']['id'] != device.device_id:
                continue
            fields = _nat_fields(device.document, policy)
        except (TypeError, AttributeError, KeyError, ValueError):
            continue
        yield f'nettrace:{snapshot.generation}:{device.device_id}', _bounded(device.name), [], fields


def observations(db, source, snapshot, data_dir):
    if source == 'nginx':
        yield from _nginx(snapshot)
    elif source == 'nettrace':
        yield from _nettrace(db, snapshot)

def coverage(source, snapshot, rows):
    if source == 'nginx':
        scopes = [fields for _, _, _, fields in rows]
        if not scopes or any(not fields.complete for fields in scopes):
            return ['Полнота nginx не подтверждена: сравниваются только явно сохранённые значения директив']
    if source == 'nettrace':
        count = sum(1 for _ in rows)
        devices = snapshot.snapshot_set.get('devices') if isinstance(snapshot.snapshot_set, dict) else None
        if not isinstance(devices, list) or count != len(devices) or count != snapshot.device_count:
            return ['Подтверждены данные NAT только для части устройств NetTrace']
    return []
