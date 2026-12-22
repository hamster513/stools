"""Independent evidence from DNS inventory, direct HTTP probes and technology analysis."""
import re
from collections import defaultdict
from collections.abc import Collection
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from api.modules.assets.external_scan_models import ExternalScanResult
from api.modules.assets.models import AssetExternalDomain
from api.modules.assets.services.external_collection import redirect_domain
from api.modules.radar.models import RadarDomainObservation

DnsState = Literal['resolved', 'partial', 'nxdomain', 'error', 'empty', 'unknown']
Availability = Literal['responded', 'denied', 'redirect', 'server_error', 'timeout', 'tls_error',
                       'no_response', 'unchecked', 'mixed']
ScanState = Literal['none', 'complete', 'partial', 'skipped', 'failed']
Row = dict[str, Any]
DNS_CHECK = 'dns_check'


def dns_state(name: str, dns: Row, has_ip: bool) -> DnsState:
    records = dns.get('records', {})
    states = {records.get(f'{q} {name}', {}).get('status') for q in ('A', 'AAAA')}
    if 'error' in states:
        return 'partial' if 'ok' in states and has_ip else 'error'
    if 'nxdomain' in states and 'ok' not in states:
        return 'nxdomain'
    if has_ip:
        return 'resolved'
    return 'empty' if states - {None} else 'unknown'


def remember_dns(db: Session, names: list[str], outcomes: dict[str, DnsState], now: datetime) -> None:
    """A negative DNS check removes the inventory row. Retain its outcome only for known reports."""
    if db.info.get('radar_package'):
        return
    sample = RadarDomainObservation
    previous = {s.domain: s for s in db.scalars(select(sample).where(
        sample.kind == DNS_CHECK, sample.domain.in_(names)))}
    missing = outcomes.keys() - previous.keys()
    tracked = set(db.scalars(select(ExternalScanResult.domain).where(
        ExternalScanResult.domain.in_(missing)).distinct())) if missing else set()
    for name in previous.keys() | tracked:
        # Keep a single current check, never the addresses or the raw resolver response.
        row = previous.get(name)
        if row is None:
            row = sample(domain=name, kind=DNS_CHECK)
            db.add(row)
        row.values = [outcomes.get(name, 'resolved')]
        row.at = now


def dns_checks(db: Session) -> dict[str, tuple[str, datetime]]:
    inventory = select(AssetExternalDomain.name, AssetExternalDomain.dns, AssetExternalDomain.checked_at)
    checks: dict[str, tuple[str, datetime]] = {
        name: (dns_state(name, dns, True), at) for name, dns, at in db.execute(inventory)
    }
    if not db.info.get('radar_package'):
        model = RadarDomainObservation
        for row in db.scalars(select(model).where(model.kind == DNS_CHECK)):
            if row.values and row.values[0] != 'resolved':
                checks.setdefault(row.domain, (row.values[0], row.at))
    return checks


def _access(code: int | None, reason: str | None) -> Availability:
    if code is not None:
        if code in (401, 403, 407):
            return 'denied'
        if 300 <= code < 400:
            return 'redirect'
        return 'server_error' if code >= 500 else 'responded'
    if reason in ('TimeoutError', 'timeout'):
        return 'timeout'
    if reason in ('SSLError', 'SSLEOFError', 'SSLCertVerificationError'):
        return 'tls_error'
    if reason in ('dns_error', 'invalid_url', 'interrupted', 'destination_out_of_scope',
                  'request_budget_exhausted', 'total_byte_limit', 'duration_limit'):
        return 'unchecked'
    return 'no_response'


def _check(row: Row, name: str) -> Row:
    dest = redirect_domain(row['final_url'])
    reasons = [r if re.fullmatch(r'[A-Za-z0-9_]{1,80}', r) else 'unknown'
               for r in [row['skip_reason'], *(row['errors'] or [])] if r]
    if dest and dest != name:
        reasons.append('other_domain')
    code = row['http_status']
    # The last status can be a different host's response. Keep the first redirect separately.
    first = next((hop['status_code'] for hop in row['redirects'] or []
                  if type(hop.get('status_code')) is int and 300 <= hop['status_code'] < 400), None)
    if dest and dest != name and first is None:
        access: Availability = 'redirect'
    else:
        access = _access(first if first and (dest != name or code is None) else code, row['skip_reason'])
    return {'protocol': row['target'].partition(':')[0], 'status': row['status'], 'code': code,
            'access': access, 'first_code': first, 'destination': dest if dest != name else None,
            'at': row['scanned_at'].isoformat(), 'reasons': list(dict.fromkeys(reasons))}


def scan_status(name: str, rows: list[Row], inbound: bool, dns: tuple[str, datetime] | None) -> Row:
    checks = [_check(r, name) for r in rows if r['target'] == r['source_target']]
    access = {r['access'] for r in checks}
    availability = 'mixed' if len(access) > 1 else next(iter(access), 'unchecked')
    completed = {c['protocol'] for c in checks if c['status'] == 'completed' and c['code'] == 200
                 and not c['destination'] and not c['reasons']}
    comparable = completed == {'http', 'https'} and all(
        r['status'] == 'completed' and r['http_status'] == 200 and not r['skip_reason']
        and not r['errors'] and redirect_domain(r['final_url']) == name for r in rows)
    # A missing destination in a legacy report precludes automatic closure.
    state: ScanState
    if comparable:
        state = 'complete'
    elif inbound or any(r['status'] in ('completed', 'partial') for r in rows):
        state = 'partial'
    elif any(c['status'] == 'aborted' for c in checks):
        state = 'failed'
    elif checks:
        state = 'skipped'
    else:
        state = 'none'
    dns_label, dns_at = dns or ('unknown', None)
    return {'scan_state': state, 'dns_state': dns_label, 'dns_at': dns_at.isoformat() if dns_at else None,
            'availability': availability,
            'checks': checks, 'comparable': comparable, 'inbound': inbound}


def group_reports(rows: Any, names: Collection[str]) -> tuple[dict[str, list[Row]], dict[str, list[Row]]]:
    direct: defaultdict[str, list[Row]] = defaultdict(list)
    inbound: defaultdict[str, list[Row]] = defaultdict(list)
    try:
        for row in rows:
            if row['domain'] in names:
                direct[row['domain']].append(row)
            dest = redirect_domain(row['final_url'])
            if (dest is not None and dest in names and dest != row['domain'] and row['status'] in ('completed', 'partial')
                    and row['http_status'] == 200):
                inbound[dest].append(row)
    finally:
        rows.close()
    return direct, inbound
