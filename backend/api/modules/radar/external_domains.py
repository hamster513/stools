"""Summaries of the latest stored HTTP and HTTPS observations per domain."""

import datetime as dt
import ipaddress
from collections import Counter, defaultdict
from typing import Any, Literal, get_args

from pydantic import BaseModel, Field
from sqlalchemy import case, cast, column, func, select
from sqlalchemy.dialects.postgresql import JSONB, JSONPATH, aggregate_order_by
from sqlalchemy.orm import Session

from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.external_scan_models import ExternalScanResult as Result
from api.modules.assets.models import AssetExternalDomainIp as Address
from api.modules.assets.services.external_collection import (
    latest_ids,
    latest_observation_data,
    redirect_domain,
    registry_names,
)
from api.modules.radar.scan_status import (
    Availability,
    DnsState,
    ScanState,
    dns_checks,
    group_reports,
    scan_status,
)
from api.timeutil import utcnow

Issue = Literal['tls_expired', 'tls_expiring', 'tls_error', 'redirect_external',
                'version_conflict', 'scan_missing', 'scan_partial', 'scan_failed', 'scan_skipped']
TlsState = Literal['unknown', 'valid', 'expiring', 'expired', 'error', 'none']
TLS_PRIORITY = {state: rank for rank, state in enumerate(('expired', 'error', 'expiring', 'valid', 'unknown', 'none'))}


class Filters(BaseModel):
    q: str = Field('', max_length=253)
    domain: str = Field('', max_length=253)
    ip: str = Field('', max_length=45)
    technology: str = Field('', max_length=512)
    issue: Issue | Literal['any', ''] = ''
    tls: TlsState | Literal[''] = ''
    scan_state: ScanState | Literal[''] = ''
    dns_state: DnsState | Literal[''] = ''
    availability: Availability | Literal[''] = ''
    sort: Literal['name', 'last_scan', 'tls_expiry'] = 'name'
    direction: Literal['asc', 'desc'] = 'asc'


def _string(value):
    return case((func.jsonb_typeof(value) == 'string', value.as_string()))


def _array(value):
    return case((func.jsonb_typeof(value) == 'array', value))


def _san_count(value):
    names = _array(value)
    invalid = func.jsonb_path_exists(names, cast('strict $[*] ? (@.type() != "string")', JSONPATH))
    return case((~invalid, func.jsonb_array_length(names)))


def _projection(array, fields, correlate=Result, **typed_fields):
    elements = func.jsonb_array_elements(_array(array)).table_valued(
        column('value', JSONB), with_ordinality='position').render_derived()
    item = elements.c.value
    values = {name: _string(item[name]) for name in fields}
    values.update({name: expr(item[name]) for name, expr in typed_fields.items()})
    arguments = [argument for pair in values.items() for argument in pair]
    return (select(func.jsonb_agg(aggregate_order_by(func.jsonb_build_object(*arguments), elements.c.position)))
            .select_from(elements).correlate(correlate).scalar_subquery())


def _latest_observations(db, *, ids=None):
    observed = latest_observation_data(ids=ids)
    report = observed.c.report
    http = report['http']
    tls = report['tls']
    legacy = tls['certificate']
    identity = func.coalesce(*(func.nullif(_string(source[key]), '') for source in (tls, legacy)
                               for key in ('sha256_fingerprint', 'issuer', 'subject')))
    tech = _projection(report['technologies'], ('name', 'category', 'version'), correlate=observed,
        versions=lambda value: func.jsonb_path_query_array(value, cast('$[*] ? (@.type() == "string")', JSONPATH)),
        version_observations=lambda value: func.jsonb_typeof(value) == 'array',
        version_conflicts=lambda value: func.jsonb_path_query_array(value, cast('$[*] ? (@.type() == "string")', JSONPATH)))
    redirects = _projection(http['redirects'], ('from_url', 'to_url'), correlate=observed,
        status_code=lambda value: case((func.jsonb_typeof(value) == 'number', value)))
    stmt = select(observed.c.domain, _string(report['target']).label('target'), observed.c.source_target,
        observed.c.id.label('report_id'), observed.c.scanned_at,
        _string(report['scan_status']).label('status'), http['status_code'].as_integer().label('http_status'),
        _string(report['final_url']).label('final_url'), _string(report['skip_reason']).label('skip_reason'),
        _string(tls['not_after_utc']).label('not_after'), _string(legacy['not_after_utc']).label('legacy_not_after'),
        _string(tls['verification_status']).label('verification'),
        _string(tls['certificate_error']).label('certificate_error'), identity.is_not(None).label('certificate_seen'),
        func.coalesce(_san_count(tls['subject_alt_names']), _san_count(legacy['subject_alt_names'])).label('san_count'),
        tech.label('technologies'), redirects.label('redirects'),
        func.jsonb_path_query_array(report['errors'], cast('$[*] ? (@.type() == "string")', JSONPATH)).label('errors'))
    return db.execute(stmt.order_by(observed.c.domain, observed.c.source_target, _string(report['target']))
                      .execution_options(yield_per=100)).mappings()


def last_successes(db: Session, statuses: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Previous successful first-party results are display-only, never input to VM or change analysis."""
    needed = {name: {c['protocol'] for c in status['checks']
                     if c['status'] != 'completed' or c['code'] != 200 or c['destination'] or c['reasons']}
              for name, status in statuses.items() if status['scan_state'] != 'complete'}
    if not any(needed.values()):
        return {}
    data = Result.data
    host = func.substring(func.lower(data['final_url'].as_string()), '^https?://([^/:?#]+)')
    ids = latest_ids().where(
        Result.domain.in_(needed), data['scan_status'].as_string() == 'completed',
        data['http']['status_code'].as_integer() == 200, data['skip_reason'].as_string().is_(None),
        data['errors'] == func.jsonb_build_array(), func.rtrim(host, '.') == Result.domain)
    grouped: defaultdict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    rows = _latest_observations(db, ids=ids)
    try:
        for row in rows:
            name = row['domain']
            scheme = row['source_target'].partition(':')[0]
            if (scheme not in needed[name] or redirect_domain(row['final_url']) != name
                    or row['status'] != 'completed' or row['http_status'] != 200 or row['errors'] or row['skip_reason']):
                continue
            entry = grouped[name].setdefault(scheme, {'protocol': scheme, 'at': row['scanned_at'].isoformat(),
                'report_id': row['report_id'], 'technologies': set()})
            for t in row['technologies'] or []:
                label = (t['name'] or '').strip()
                if not label or label.casefold() == 'hsts':
                    continue
                versions = sorted({v for v in [t['version'], *(t['versions'] or []),
                                              *(t['version_conflicts'] or [])] if v})
                entry['technologies'].add(' '.join([label, ' / '.join(versions)]).strip())
    finally:
        rows.close()
    return {name: [{**row, 'technologies': sorted(row['technologies'])} for row in reports.values()]
            for name, reports in grouped.items()}


def _tls_observation(row, now):
    destination = row['final_url'] or row['target']
    not_after = None
    for expiry in (row['not_after'], row['legacy_not_after']):
        if not expiry:
            continue
        try:
            value = dt.datetime.fromisoformat(expiry)
            if value.tzinfo is not None:
                not_after = value.astimezone(dt.UTC)
                break
        except (ValueError, OverflowError):
            continue
    san_count = row['san_count']
    certificate_seen = (bool(not_after or row['certificate_seen'] or san_count)
                        or (san_count == 0 and not row['certificate_error']))
    if not_after and not_after <= now:
        state = 'expired'
    elif row['verification'] == 'failed' or row['certificate_error']:
        state = 'error'
    elif not_after and not_after <= now + dt.timedelta(days=30):
        state = 'expiring'
    elif not_after:
        state = 'valid'
    elif destination.startswith('http://') and row['http_status'] is not None and not certificate_seen:
        state = 'none'
    else:
        state = 'unknown'
    return {'state': state, 'not_after': not_after, 'san_count': san_count if certificate_seen else None,
            'target': row['target'], 'url': row['final_url'] if certificate_seen else None}


def _summarize(name, rows, registered, now, related=(), dns=None):
    status = scan_status(name, rows, bool(related), dns)
    technologies, redirects, http, tls, inbound = {}, {}, [], [], []
    last_scan = None
    for row in [*rows, *related]:
        target = row['target']
        destination = row['final_url'] if redirect_domain(row['final_url']) else None
        last_scan = max(last_scan or row['scanned_at'], row['scanned_at'])
        (http if row['domain'] == name else inbound).append({'target': target, 'source_target': row['source_target'],
                     'report_id': row['report_id'], 'is_page': target != row['source_target'], 'status': row['status'],
                     'http_status': row['http_status'], 'final_url': destination, 'scanned_at': row['scanned_at'],
                     'skip_reason': row['skip_reason'], 'errors': row['errors'] or []})
        tls.append(_tls_observation({**row, 'final_url': destination}, now))
        for observation in row['technologies'] or []:
            label = (observation['name'] or '').strip()
            key = label.casefold()
            if not key or key == 'hsts':
                continue
            item = technologies.setdefault(key, {'name': label, 'category': None,
                'versions': set(), 'targets': set(), 'destinations': set(), '_tracked': True, '_conflict': False})
            if not item['category'] or item['category'] == 'unknown':
                item['category'] = observation['category'] or item['category']
            item['versions'].update(value for value in [observation['version'], *(observation['versions'] or []), *(observation['version_conflicts'] or [])] if value)
            if observation['version']:
                item['_tracked'] &= bool(observation['version_observations'])
            item['_conflict'] |= bool(observation['version_conflicts'])
            item['targets'].add(target)
            if destination:
                item['destinations'].add(destination)
        for hop in (row['redirects'] or []) if row['domain'] == name else []:
            to = hop['to_url']
            if not (domain := redirect_domain(to)):
                continue
            source = hop['from_url'] if redirect_domain(hop['from_url']) else target
            code = hop['status_code']
            code = code if type(code) is int and 300 <= code <= 399 else None
            item = redirects.setdefault((source, to, code), {'from': source, 'to': to, 'status_code': code,
                'in_registry': domain in registered, 'domain': domain, 'targets': set()})
            item['targets'].add(target)
    technology_items = [{**item, 'versions': sorted(item['versions']), 'targets': sorted(item['targets']),
                         'destinations': sorted(item['destinations']), 'conflict': item['_conflict'] or (len(item['versions']) > 1 and not item['_tracked'])}
                        for _, item in sorted(technologies.items())]
    for item in technology_items:
        item.pop('_tracked'); item.pop('_conflict')
    redirect_items = [{**item, 'targets': sorted(item['targets'])} for item in redirects.values()]
    certificate = min(tls, key=lambda x: (TLS_PRIORITY[x['state']],
                                         x['not_after'] or dt.datetime.max.replace(tzinfo=dt.UTC),
                                         x['url'] is None, x['san_count'] is None),
                      default={'state': 'unknown', 'not_after': None, 'san_count': None, 'target': None, 'url': None})
    scan_state = status['scan_state']
    issues = []
    if certificate['state'] in ('expired', 'expiring', 'error'):
        issues.append('tls_' + certificate['state'])
    if any(not hop['in_registry'] for hop in redirect_items):
        issues.append('redirect_external')
    if any(item['conflict'] for item in technology_items):
        issues.append('version_conflict')
    if scan_state != 'complete':
        issues.append('scan_missing' if scan_state == 'none' else 'scan_' + scan_state)
    return {'name': name, 'last_scanned_at': last_scan, **status, 'technologies': technology_items,
            'redirects': redirect_items, 'tls': certificate, 'http': http, 'related_observations': inbound, 'issues': issues}


def external_domain_rows(db, filters):
    names = set(db.scalars(registry_names()))
    domain = filters.domain.strip()
    exact = fqdn(domain) if domain else None
    addresses = None
    if filters.ip.strip():
        try:
            ip = str(ipaddress.ip_address(filters.ip.strip()))
            addresses = set(db.scalars(select(Address.domain).where(Address.address == ip)))
        except ValueError:
            addresses = set()
    search = filters.q.strip().casefold()
    ip_matches = set(db.scalars(select(Address.domain).where(Address.address.contains(search, autoescape=True)))) if search else set()
    technology = filters.technology.strip().casefold()
    now = utcnow()
    issues = Counter(dict.fromkeys(get_args(Issue), 0))
    technologies = {}
    matches = []

    def collect(row):
        issues.update(row['issues'])
        labels = {tech['name'].casefold(): tech['name'] for tech in row['technologies']}
        for key, name in labels.items():
            technologies.setdefault(key, name)
        issue_matches = bool(row['issues']) if filters.issue == 'any' else not filters.issue or filters.issue in row['issues']
        search_matches = (search in row['name'] or row['name'] in ip_matches or any(search in key for key in labels)
                          or any(search in version.casefold() for item in row['technologies'] for version in item['versions']))
        if ((domain and row['name'] != exact) or not search_matches or not issue_matches
                or (addresses is not None and row['name'] not in addresses)
                or (technology and technology not in labels)
                or (filters.tls and filters.tls != row['tls']['state'])
                or (filters.dns_state and filters.dns_state != row['dns_state'])
                or (filters.availability and filters.availability != row['availability'])
                or (filters.scan_state and filters.scan_state != row['scan_state'])):
            return
        matches.append(row)

    direct, inbound = group_reports(_latest_observations(db), names)
    dns = dns_checks(db)
    for name in sorted(names):
        collect(_summarize(name, direct[name], names, now, inbound[name], dns.get(name)))

    descending = filters.direction == 'desc'
    matches.sort(key=lambda row: row['name'], reverse=descending and filters.sort == 'name')
    if filters.sort != 'name':
        missing, present = [], []
        date_key = (lambda row: row['last_scanned_at']) if filters.sort == 'last_scan' else (lambda row: row['tls']['not_after'])
        for row in matches:
            (missing if date_key(row) is None else present).append(row)
        matches = sorted(present, key=date_key, reverse=descending) + missing
    return matches, {'issues': dict(issues), 'technologies': [technologies[key] for key in sorted(technologies)]}
