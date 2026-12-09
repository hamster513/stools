"""Summaries of the latest stored HTTP and HTTPS observations per domain."""

import datetime as dt
import ipaddress
from collections import Counter, defaultdict
from typing import Literal, get_args

from pydantic import BaseModel, Field
from sqlalchemy import case, cast, column, func, select
from sqlalchemy.dialects.postgresql import JSONB, JSONPATH, aggregate_order_by

from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.external_scan_models import ExternalScanResult as Result
from api.modules.assets.models import AssetExternalDomainIp as Address
from api.modules.assets.services.external_collection import (
    latest_observation_data,
    redirect_domain,
    registry_names,
)
from api.timeutil import utcnow

Issue = Literal['tls_expired', 'tls_expiring', 'tls_error', 'redirect_external',
                'version_conflict', 'scan_missing', 'scan_partial', 'scan_failed']
ScanState = Literal['none', 'complete', 'partial', 'failed']
TlsState = Literal['unknown', 'valid', 'expiring', 'expired', 'error', 'none']
INCOMPLETE_REASONS = {'total_byte_limit', 'site_byte_limit', 'duration_limit', 'request_budget_exhausted',
                      'body_limit_exceeded', 'interrupted', 'redirect_out_of_scope', 'redirect_limit'}
TLS_PRIORITY = {state: rank for rank, state in enumerate(('expired', 'error', 'expiring', 'valid', 'unknown', 'none'))}


class Filters(BaseModel):
    q: str = Field('', max_length=253)
    domain: str = Field('', max_length=253)
    ip: str = Field('', max_length=45)
    technology: str = Field('', max_length=512)
    issue: Issue | Literal['any', ''] = ''
    tls: TlsState | Literal[''] = ''
    scan_state: ScanState | Literal[''] = ''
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


def _latest_observations(db):
    observed = latest_observation_data()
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


def _summarize(name, rows, registered, now, related=()):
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
    completed = {row['target'].split(':', 1)[0] for row in http if row['status'] == 'completed' and not row['is_page']}
    scan_state = 'none'
    if completed == {'http', 'https'}:
        scan_state = 'complete'
    elif completed or inbound or any(row['status'] == 'partial' or row['skip_reason'] in INCOMPLETE_REASONS for row in http):
        scan_state = 'partial'
    elif http:
        scan_state = 'failed'
    issues = []
    if certificate['state'] in ('expired', 'expiring', 'error'):
        issues.append('tls_' + certificate['state'])
    if any(not hop['in_registry'] for hop in redirect_items):
        issues.append('redirect_external')
    if any(item['conflict'] for item in technology_items):
        issues.append('version_conflict')
    if scan_state != 'complete':
        issues.append('scan_missing' if scan_state == 'none' else 'scan_' + scan_state)
    return {'name': name, 'last_scanned_at': last_scan, 'scan_state': scan_state, 'technologies': technology_items,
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
                or (filters.scan_state and filters.scan_state != row['scan_state'])):
            return
        matches.append(row)

    observations = _latest_observations(db)
    direct, inbound = defaultdict(list), defaultdict(list)
    try:
        for row in observations:
            direct[row['domain']].append(row)
            destination = redirect_domain(row['final_url'])
            if (destination in names and destination != row['domain']
                    and row['status'] in ('completed', 'partial') and row['http_status'] == 200):
                inbound[destination].append(row)
    finally:
        observations.close()
    for name in sorted(names):
        collect(_summarize(name, direct[name], names, now, inbound[name]))

    descending = filters.direction == 'desc'
    matches.sort(key=lambda row: row['name'], reverse=descending and filters.sort == 'name')
    if filters.sort != 'name':
        missing, present = [], []
        date_key = (lambda row: row['last_scanned_at']) if filters.sort == 'last_scan' else (lambda row: row['tls']['not_after'])
        for row in matches:
            (missing if date_key(row) is None else present).append(row)
        matches = sorted(present, key=date_key, reverse=descending) + missing
    return matches, {'issues': dict(issues), 'technologies': [technologies[key] for key in sorted(technologies)]}
