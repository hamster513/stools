"""Resolve literal nginx names through the system resolver. No DNS search suffixes."""
import datetime as dt
import ipaddress
import re

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver


def fqdn(value):
    if not isinstance(value, str):
        return None
    try:
        name = value.removesuffix('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None
    labels = name.split('.')
    if (len(labels) < 2 or len(name) > 253 or labels[-1].isdigit()
            or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels)):
        return None
    return name


def public_ip(value):
    ip = ipaddress.ip_address(value)
    effective = ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip
    return effective.is_global and not effective.is_multicast and not effective.is_reserved


def system_resolver():
    resolver = dns.resolver.Resolver()
    resolver.timeout = 1.5
    resolver.lifetime = 4.0
    resolver.cache = dns.resolver.LRUCache(max_size=16384)
    return resolver


def _target(name):
    return str(name).lower().removesuffix('.') or '.'


def lookup(name, previous, resolver, now: dt.datetime):
    records = {}
    errors = []
    previous = previous or {}

    def read(owner, kind):
        key = f'{kind} {owner}'
        if key in records:
            return records[key]['values']
        try:
            answer = resolver.resolve(owner + '.', kind, search=False, raise_on_no_answer=False)
            values = []
            for rr in answer:
                if kind in ('A', 'AAAA'):
                    values.append(rr.address)
                elif kind == 'NS':
                    values.append(_target(rr.target))
                elif kind == 'MX':
                    values.append({'host': _target(rr.exchange), 'priority': rr.preference})
                elif kind == 'SOA':
                    values.append({'primary': _target(rr.mname), 'contact': _target(rr.rname), 'serial': rr.serial,
                                   'refresh': rr.refresh, 'retry': rr.retry, 'expire': rr.expire, 'minimum': rr.minimum})
            records[key] = {'owner': owner, 'type': kind, 'values': values, 'status': 'ok' if values else 'empty',
                            'ttl': answer.rrset.ttl if answer.rrset is not None else None,
                            'canonical': _target(answer.canonical_name), 'at': now.isoformat()}
        except dns.resolver.NXDOMAIN:
            records[key] = {'owner': owner, 'type': kind, 'values': [], 'status': 'nxdomain', 'at': now.isoformat()}
        except (dns.exception.DNSException, OSError):
            errors.append(key)
            old = previous.get('records', {}).get(key, {})
            records[key] = {**old, 'owner': owner, 'type': kind, 'values': old.get('values', []), 'status': 'error'}
        return records[key]['values']

    ips = set()
    fresh = False
    for kind in ('A', 'AAAA'):
        public = {ip for ip in read(name, kind) if public_ip(ip)}
        ips.update(public)
        fresh |= bool(public) and records[f'{kind} {name}']['status'] == 'ok'
    zone = None
    if ips:
        try:
            zone_name = dns.resolver.zone_for_name(dns.name.from_text(name + '.'), resolver=resolver, lifetime=5)
            zone = _target(zone_name) if zone_name != dns.name.root else None
        except (dns.exception.DNSException, OSError):
            errors.append('SOA zone')
            zone = previous.get('zone')
        targets = set()
        if zone:
            read(zone, 'SOA')
            targets.update(read(zone, 'NS'))
        for owner in dict.fromkeys([name, zone]):
            if owner:
                targets.update(mx['host'] for mx in read(owner, 'MX'))
        for target in sorted(targets - {'.'}):
            read(target, 'A')
            read(target, 'AAAA')
    return sorted(ips), {'zone': zone, 'records': records, 'errors': errors}, fresh
