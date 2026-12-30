"""Passive per-publication evidence. No lookups or scans on the dashboard."""
from __future__ import annotations

import datetime as dt
from ipaddress import IPv4Network
from typing import Any

from api.modules.radar.paths import port_ranges, transport_name

Endpoint = tuple[str, str, int]


def _port(value: Any) -> int | None:
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 5:
        value = int(value)
    return value if type(value) is int and 1 <= value <= 65535 else None


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
        return parsed.astimezone(dt.UTC).isoformat() if parsed.tzinfo else None
    except (ValueError, OverflowError):
        return None


def _record(entry: Any, transport: str, explicit: bool) -> tuple[str, int, str | None] | None:
    observed = None
    if isinstance(entry, dict):
        state = str(entry.get('state', entry.get('status', ''))).strip().lower()
        if state and state != 'open':
            return None
        if entry.get('open', True) is not True or entry.get('is_open', True) is not True:
            return None
        if not (explicit or state == 'open' or entry.get('open') is True or entry.get('is_open') is True):
            return None
        proto = transport_name(entry.get('protocol', entry.get('proto', transport)))
        if transport and proto != transport:
            return None
        observed = _timestamp(entry.get('observed_at') or entry.get('last_seen'))
        number = _port(entry.get('port'))
    else:
        if not explicit:
            return None
        proto, number = transport, _port(entry)
    if proto not in ('tcp', 'udp') or number is None:
        return None
    return proto, number, observed


def collect_open_ports(ip: str, host: dict[str, Any], found: dict[Endpoint, str | None]) -> None:
    """Only explicit open state or a dedicated open list is positive evidence."""
    for key in ('open_ports', 'ports', 'services', 'open_tcp_ports', 'open_udp_ports'):
        value = host.get(key)
        transport = {'open_tcp_ports': 'tcp', 'open_udp_ports': 'udp'}.get(key, '')
        groups = value.items() if isinstance(value, dict) and not transport else [(transport, value)]
        for raw, entries in groups:
            protocol = transport_name(raw)
            if protocol not in ('', 'tcp', 'udp') or not isinstance(entries, list):
                continue
            for entry in entries:
                record = _record(entry, protocol, key.startswith('open_'))
                if record is None:
                    continue
                proto, port, observed = record
                endpoint = (ip, proto, port)
                if endpoint not in found or (observed or '') > (found[endpoint] or ''):
                    found[endpoint] = observed


def attach_observations(rows: list[dict[str, Any]], snapshot: dict[str, Any]) -> None:
    """Index the saved project once. Return only evidence matching this page's external services."""
    if not snapshot.get('imported_at'):
        return
    hosts = set(snapshot.get('ips', []))
    by_ip: dict[str, list[dict[str, Any]]] = {}
    for item in snapshot.get('port_observations', []):
        by_ip.setdefault(item['ip'], []).append(item)
    for row in rows:
        pub = row['publication']
        info: dict[str, Any] = {'imported_at': snapshot['imported_at'], 'complete': snapshot.get('complete'),
                                'status': 'unmatched', 'ports': []}
        row['scanfactory'] = info
        try:
            network = IPv4Network(str(pub.get('external')))
        except ValueError:
            continue
        if network.prefixlen != 32:
            continue
        ip = str(network.network_address)
        proto = transport_name(pub.get('protocol'))
        ranges = port_ranges(pub.get('ports'))
        if ip not in hosts:
            info['status'] = 'absent'
        elif not by_ip.get(ip):
            info['status'] = 'ip_only'
        elif proto in ('tcp', 'udp', 'any') and ranges:
            info['ports'] = [
                {k: item[k] for k in ('protocol', 'port', 'observed_at') if k in item}
                for item in by_ip[ip] if (proto == 'any' or item['protocol'] == proto)
                and any(lo <= item['port'] <= hi for lo, hi in ranges)
            ]
            info['status'] = 'observed' if info['ports'] else 'no_match'
