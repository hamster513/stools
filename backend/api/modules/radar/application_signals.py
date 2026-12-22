"""Batch projection of saved Radar evidence. No network calls, credentials or full reports."""
import hashlib
from collections import defaultdict
from datetime import datetime
from itertools import islice
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.modules.assets.external_scan_models import ExternalScanImport, ExternalScanResult
from api.modules.assets.services.external_collection import latest_ids, redirect_domain
from api.modules.assets.services.external_domains import inventory_details
from api.modules.radar import clusters
from api.modules.radar.application_signal_hosts import Link, annotate_hosts
from api.modules.radar.catalog import nginx_catalog
from api.modules.radar.destinations import DestinationIndex
from api.modules.radar.external_domains import (
    TLS_PRIORITY,
    _latest_observations,
    _tls_observation,
    last_successes,
)
from api.modules.radar.models import NettraceConfig, NettraceDevice, PublicationAccess
from api.modules.radar.nettrace_service import saved_snapshot
from api.modules.radar.paths import match_sites, nat_preserves_port, parse_listener, port_ranges
from api.modules.radar.scan_status import dns_checks, group_reports, scan_status
from api.modules.radar.scanfactory import host_snapshot
from api.platform.radar_bundle.domain_walk import domain_paths
from api.timeutil import utcnow

Row = dict[str, Any]
Publications = defaultdict[str, dict[tuple[str, str], tuple[Row, bool]]]
MAX_PATHS = 300


def _fact(source: str, label: str, value: str, at: datetime | str | None, check: str | None = None) -> Row:
    return {'source': source, 'label': label, 'value': value, 'confirmed': bool(check),
            'at': at.isoformat() if isinstance(at, datetime) else at, **({'check': check} if check else {})}


def _dns(result: Row, item: Row, sf: Row, active: set[str]) -> None:
    ips = sorted(item['addresses'])
    current = item['dns_current'] and not item['partial'] and bool(ips)
    if not ips:
        return
    result['facts'].append(_fact('DNS', 'A / AAAA', ', '.join(ips), item['verified_at'], 'dns' if current else None))
    records = list(ips)
    for record in item['dns'].get('records', {}).values():
        kind = record.get('type')
        if kind not in ('NS', 'MX') or not record.get('values'):
            continue
        values = sorted(f"{v.get('host')} ({v.get('priority')})" if isinstance(v, dict) else str(v)
                        for v in record['values'])
        label = f"{kind} · {record.get('owner')}"
        result['facts'].append(_fact('DNS', label, ', '.join(values), record.get('at'),
                                     'dns' if current and record.get('status') == 'ok' else None))
        records.extend(f'{label} · {value}' for value in values)
    if current:
        result['history']['dns'] = sorted(records)
    if sf.get('imported_at'):
        hits = sorted(set(ips) & active)
        value = (', '.join(hits) if hits else 'Совпадений нет') + ' · данные только об IP, без портов'
        if not sf.get('complete'):
            value += ' · неполный снимок'
        result['facts'].append(_fact('ScanFactory', 'Активные адреса', value, sf['imported_at'],
                                     'scanfactory' if current and sf.get('complete') else None))


def _reports(db: Session, results: dict[str, Row]) -> None:
    scanners: defaultdict[str, set[str | None]] = defaultdict(set)
    stmt = (select(ExternalScanResult.domain, ExternalScanImport.metadata_json['manifest']['scanner_sha256'].as_string())
            .join(ExternalScanImport).where(ExternalScanResult.id.in_(latest_ids())))
    for domain, scanner in db.execute(stmt):
        # Older kits identify a build by a map of component hashes. PostgreSQL jsonb
        # serialises this deterministically; keep only a bounded build identity.
        scanners[domain].add(hashlib.sha256(scanner.encode()).hexdigest() if scanner else None)
    web, inbound = group_reports(_latest_observations(db), results)
    dns = dns_checks(db)
    tls: defaultdict[str, list[tuple[Row, datetime]]] = defaultdict(list)
    now = utcnow()
    for name, result in results.items():
        if len(scanners[name]) == 1:
            result['scanner'] = next(iter(scanners[name]))
        status = scan_status(name, web[name], bool(inbound[name]), dns.get(name))
        result.update(status)
        if web[name]:
            result['scanned_at'] = max(r['scanned_at'] for r in web[name]).isoformat()
        for row in [*web[name], *inbound[name]]:
            destination = redirect_domain(row['final_url']) if row['final_url'] else row['domain']
            if destination == name and (row['final_url'] or row['target']).startswith('https://'):
                tls[name].append((_tls_observation(row, now), row['scanned_at']))
            if row['domain'] == name and row['target'] == row['source_target']:
                value = f"{urlsplit(row['target']).scheme.upper()} · {row['http_status'] or 'нет ответа'}"
                result['facts'].append(_fact('External domains', f"Отчёт №{row['report_id']}", value,
                                             row['scanned_at'], 'scan' if status['comparable'] else None))
        if tls[name]:
            cert, at = min(tls[name], key=lambda v: TLS_PRIORITY[v[0]['state']])
            state = cert['state']
            label = {'expired': 'Срок сертификата истёк', 'expiring': 'До истечения не более 30 дней',
                     'error': 'Ошибка проверки сертификата', 'valid': 'Действующий сертификат'}.get(state)
            value = label or 'Статус сертификата неизвестен'
            if cert['not_after']:
                value += ' · до ' + cert['not_after'].date().isoformat()
            result['facts'].append(_fact('TLS', 'Сертификат HTTPS', value, at, 'tls' if label else None))
            if label and state in ('error', 'expired', 'expiring'):
                result['issues'].append({'code': 'tls_' + state, 'source': 'TLS', 'title': label,
                                         'severity': 'medium' if state == 'expiring' else 'high',
                                         'detail': f'{name} · {value}', 'subject': name})
    for name, reports in last_successes(db, results).items():
        results[name]['last_success'] = reports


def _publications(db: Session, addresses: set[str]) -> tuple[Publications, bool, datetime | None]:
    cfg = db.get(NettraceConfig, 1)
    snap = saved_snapshot(db, cfg)
    by_ip: Publications = defaultdict(dict)
    if not snap or not addresses:
        return by_ip, False, None
    membership = clusters.membership(clusters.directory(db, cfg)['groups'])
    access = {(row, idx): status for row, idx, status in db.execute(
        select(PublicationAccess.device_row_id, PublicationAccess.publication_index, PublicationAccess.status)
        .join(NettraceDevice).where(NettraceDevice.snapshot_id == snap.id))}
    doc = NettraceDevice.document
    stmt = select(NettraceDevice.id, NettraceDevice.device_id, NettraceDevice.name, doc['publications_meta'],
                  doc['publications'], doc['rules']).where(NettraceDevice.snapshot_id == snap.id)
    count = 0
    complete = True
    for row, uid, name, meta, publications, rules in db.execute(stmt.execution_options(yield_per=1)):
        count += 1
        if not meta or meta.get('status') != 'ok' or meta.get('truncated') or not isinstance(publications, list):
            complete = False
            continue
        source = {r['id']: r for r in rules or () if r.get('id')}
        for idx, pub in enumerate(publications):
            ip = pub.get('external')
            if ip in addresses:
                desc = f"{membership.get(uid, name)} · {ip} → {pub.get('internal')} · {pub.get('protocol')}/{pub.get('ports')}"
                key = desc, access.get((row, idx), 'unknown')
                preserved = nat_preserves_port(pub, source.get(pub.get('nat_rule_id')))
                # If two cluster members disagree about port translation, do not infer a listener.
                by_ip[ip][key] = pub, preserved and by_ip[ip].get(key, (pub, True))[1]
    return by_ip, bool(complete and count and count == snap.device_count), snap.collected_at


def _nat(result: Row, item: Row, by_ip: Publications, complete: bool, at: datetime | None) -> None:
    if not at or not item['addresses']:
        return
    known = complete and result['history']['dns'] is not None
    publications = sorted({v for ip in item['addresses'] for v in by_ip[ip]})
    values = []
    for desc, state in publications:
        verdict = {'all': 'разрешено', 'blocked': 'запрещено', 'subset': 'частично разрешено'}.get(state, 'неизвестно')
        value = f'{desc} · firewall {verdict}'
        values.append(value)
        result['facts'].append(_fact('NetTrace', 'NAT по IP домена', value, at, 'nettrace' if state != 'unknown' and known else None))
    if known and all(status != 'unknown' for _, status in publications):
        result['history']['publications'] = values
    if not publications:
        result['facts'].append(_fact('NetTrace', 'NAT по IP домена',
                                     'Нет точного совпадения' if known else 'Неполные данные', at))
    if known and result['comparable'] and (not publications or all(
            state == 'blocked' for _, state in publications)):
        result['issues'].append({'code': 'publication_mismatch', 'source': 'NetTrace',
                                 'title': 'Проверить публикацию домена', 'severity': 'info',
                                 'detail': 'Внешний отчёт получен, но для адресов DNS нет точной публикации '
                                           'или все найденные публикации закрыты по модели. Возможен другой путь.'})


def _nat_routes(item: Row, sources: list[Row], by_ip: Publications,
                at: datetime | None) -> dict[tuple[int, int, int], list[Row]]:
    """Address-only observations stay at the domain level. Require an exact port-preserving NAT for a route."""
    links: dict[tuple[int, int, int], list[Row]] = defaultdict(list)
    if not sources or item['partial']:
        return links
    for ip in item['addresses']:
        for (desc, _), (pub, preserved) in by_ip[ip].items():
            ports = port_ranges(pub.get('ports'))
            if not preserved or not ports or pub.get('protocol') not in ('tcp', 'any') or not isinstance(pub.get('internal'), str):
                continue
            for site in match_sites(sources, pub['internal']):
                if site['evidence'] not in ('listen', 'config_listen', 'manual'):
                    continue
                if any(lo <= site['port'] <= hi for lo, hi in ports):
                    key = site['snapshot_id'], site['site'], site['port']
                    fact = _fact('NetTrace', 'Совпали адрес и порт nginx', desc, at, 'nat')
                    if fact not in links[key]:
                        links[key].append(fact)
    return links


def _route(row: Row, entry: Row, port: int | None) -> Row:
    first = row['steps'][0]
    raw = first['location'].partition('?')[0].partition('#')[0]
    match = raw.removeprefix('^~ ').removeprefix('= ')
    path = match if match.startswith('/') else '/'
    uncertain = bool(not match.startswith('/') or port is None or row['ambiguous']
                     or raw.startswith('= ') or raw != first['location'])
    status = 'ambiguous' if row['ambiguous'] else row['status']
    address = row['owner'] or row['address']
    hops = [step['hostname'] for step in row['steps']]
    if address:
        hops.append(address + (f":{row['port']}" if row['port'] else ''))
    at = entry['imported_at']
    facts = [_fact('nginx', f"Снимок №{first['snapshot_id']} · {raw}", ' → '.join(hops), at,
                   'nginx' if status in ('local', 'backend') and port else None)]
    issues = []
    site = entry['sites'][first['site']]
    for route in site.get('routes', []):
        if (route.get('file'), route.get('line')) != (first['file'], first['line']):
            continue
        modes = [s['value'] for s in route.get('settings', []) if s['name'] == 'wallarm_mode']
        if modes:
            facts.append(_fact('Wallarm', 'Режим по конфигурации', ', '.join(modes), at,
                               'waf' if len(modes) == 1 and not row['ambiguous'] else None))
            if modes == ['off'] and not row['ambiguous']:
                issues.append({'code': 'waf_off', 'source': 'Wallarm', 'severity': 'medium', 'subject': first['hostname'],
                               'title': 'Wallarm отключён в конфигурации', 'detail': f"{first['hostname']} · {raw}"})
        break
    return {'port': port, 'path': path, 'address': address, 'status': status, 'uncertain': uncertain,
            'facts': facts, 'issues': issues}


def _applicable(route: Row, obj: Row, siblings: list[Row]) -> bool:
    """Compare host inventory only to matching pages, not to another location's component."""
    path = obj.get('path')
    if route['uncertain'] or obj.get('conflict') or route['port'] != obj.get('port') or not path:
        return False
    if not path.startswith(route['path']):
        return False
    for sibling in siblings:
        if sibling['port'] != route['port']:
            continue
        if sibling['uncertain']:
            return False
        if len(sibling['path']) > len(route['path']) and path.startswith(sibling['path']):
            return False
    return True


def _routes(db: Session, results: dict[str, Row], items: dict[str, Row], technologies: dict[str, list[Row]],
            by_ip: Publications, at: datetime | None) -> None:
    # Keep route history independent of access to Assets, including IP aliases.
    try:
        catalog, _, warnings = nginx_catalog(db, {}, stored_only=True)
    except HTTPException as error:
        if error.status_code != 413:
            raise
        for result in results.values():
            result['facts'].append(_fact('nginx', 'Ограничение', error.detail, None))
        return
    index = DestinationIndex(catalog, trace=True)
    servers = {s['snapshot_id']: s for s in catalog}
    links: list[Link] = []
    for name, result in results.items():
        sources = items[name]['sources']
        if not sources:
            continue
        stream, missing = domain_paths(name, sources, catalog, index)
        roots = [servers[s['snapshot_id']] for s in sources if s['snapshot_id'] in servers]
        nat = _nat_routes(items[name], roots, by_ip, at)
        history = set()
        endpoints = []
        complete = not missing and not any('старой версией' in w for w in warnings)
        for row in islice(stream, MAX_PATHS + 1):
            first = row['steps'][0]
            listeners = {p['port'] for raw in first['listen'] if (p := parse_listener(raw))}
            for port in sorted(listeners) or [None]:
                if len(result['routes']) >= MAX_PATHS:
                    complete = False
                    break
                route = _route(row, servers[first['snapshot_id']], port)
                if port:
                    route['facts'].extend(nat.get((first['snapshot_id'], first['site'], port), []))
                result['routes'].append(route)
                if row['status'] not in ('local', 'backend') or not port:
                    complete = False
                    continue
                location = first['location'].partition('?')[0].partition('#')[0]
                history.add(f"{port} · {location} · {route['facts'][0]['value']}")
                endpoints.append((route, row['owner']))
        for route, owner in endpoints:
            matched = [o for o in technologies.get(name, []) if _applicable(route, o, result['routes'])]
            links.append((route, owner, matched))
        if complete and history:
            result['history']['routes'] = sorted(history)
        else:
            result['facts'].append(_fact('nginx', 'Ограничение', 'Часть маршрутов не сопоставлена или неполна', None))
    annotate_hosts(db, links)


def collect_signals(db: Session, domains: list[str], technologies: dict[str, list[Row]]) -> dict[str, Row]:
    """Build internal evidence. The response layer filters facts and issues by their required areas."""
    if not domains:
        return {}
    items = inventory_details(db, domains, include_sources=True)
    results: dict[str, Row] = {name: {
        'facts': [], 'issues': [], 'routes': [], 'scan_state': 'none', 'scanned_at': None, 'scanner': None,
        'history': {'dns': None, 'routes': None, 'publications': None}} for name in domains}
    sf = host_snapshot(db)
    active = set(sf.get('ips', []))
    by_ip, complete, at = _publications(db, {ip for item in items.values() for ip in item['addresses']})
    _reports(db, results)
    for name, result in results.items():
        _dns(result, items[name], sf, active)
        _nat(result, items[name], by_ip, complete, at)
    _routes(db, results, items, technologies, by_ip, at)
    return results
