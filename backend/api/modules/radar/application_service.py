"""One atomic projection per refresh. Never contact an external service on a page read."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from api.modules.assets.services.external_collection import registry_names
from api.platform.findings.service import reconcile
from api.platform.radar_bundle.runtime import active_package
from api.timeutil import utcnow

from .application_changes import recent_changes
from .application_findings import scope_for
from .models import (
    RadarApplication,
    RadarApplicationMetric,
    RadarDomainAssessment,
    RadarDomainObservation,
    RadarIssue,
)

Row = dict[str, Any]
LEVELS = ('info', 'low', 'medium', 'high', 'critical')
MAX_AGE = dt.timedelta(days=30)


def lock(db: Session) -> None:
    if db.get_bind().dialect.name == 'postgresql':
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext('radar.application'))"))


def app_data(row: RadarApplication) -> Row:
    return {**row.data, 'id': row.id, 'revision': row.revision, 'updated_at': row.updated_at, 'updated_by': row.updated_by}


class Bindings:
    def __init__(self, apps: list[Row]):
        self.by_id = {a['id']: a for a in apps}
        self.by_domain: dict[str, list[tuple[int, Row]]] = defaultdict(list)
        for app in apps:
            for binding in app['bindings']:
                self.by_domain[binding['domain']].append((app['id'], binding))

    def ids(self, name: str, target: Row | None = None) -> list[int]:
        candidates = self.by_domain.get(name, [])
        if target is None:
            return sorted({i for i, _ in candidates})
        port = target.get('port')
        path = target.get('path') or '/'
        # Most specific path wins, then an explicit port. Never guess a regex location.
        matches = []
        for app_id, binding in candidates:
            prefix = binding['path']
            if binding['port'] is not None and port != binding['port']:
                continue
            if target.get('uncertain') and (prefix != '/' or len(candidates) != 1):
                continue
            if prefix == '/' or path == prefix or path.startswith(prefix + '/'):
                matches.append((len(prefix), binding['port'] is not None, app_id))
        return [max(matches)[2]] if matches else []


def stale(data: Row, now: dt.datetime) -> bool:
    stamp = data.get('scanned_at')
    if not stamp or data.get('scan_state') != 'complete':
        return True
    when = dt.datetime.fromisoformat(stamp)
    return now - when.replace(tzinfo=when.tzinfo or dt.UTC) > MAX_AGE


def _identity(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _observations(db: Session, signals: dict[str, Row], now: dt.datetime) -> None:
    model = RadarDomainObservation
    latest = select(func.max(model.id)).group_by(model.domain, model.kind)
    previous = {(s.domain, s.kind): s.values for s in db.scalars(select(model).where(model.id.in_(latest)))}
    for domain, signal in signals.items():
        for kind, values in signal.pop('history').items():
            if values is None:
                continue
            sample = sorted(set(values))
            if sample != previous.get((domain, kind)):
                if (domain, kind) in previous:
                    signal['network_changed_at'] = now.isoformat()
                db.add(model(domain=domain, kind=kind, at=now, values=sample))


def _bulletin_changes(old: dict[str, Row], signals: dict[str, Row], now: dt.datetime) -> None:
    # The same bulletin on a second web page is not a new advisory.
    def all_findings(data: dict[str, Row]) -> Iterator[Row]:
        for d in data.values():
            for tech in d.get('technologies', []):
                yield from tech['findings']

    previous = {f['id']: f for f in all_findings(old)}
    for finding in all_findings(signals):
        before = previous.get(finding['id'])
        if before is None:
            change = 'new' if old else 'baseline'
        elif any(before.get(k) != finding.get(k) for k in ('fingerprint', 'severity', 'kev', 'updated_at')):
            change = 'changed'
        else:
            finding.update(change=before.get('change'), changed_at=before.get('changed_at'))
            continue
        finding.update(change=change, changed_at=now.isoformat())


def _candidates(data: Row, owners: list[Row], now: dt.datetime) -> Iterator[tuple[Row, Row | None]]:
    for issue in data.pop('issues'):
        yield issue, None
    if stale(data, now):
        yield {'code': 'stale', 'title': 'Нет полного анализа технологий за 30 дней', 'source': 'External domains',
               'severity': 'info', 'detail': 'Проверка отсутствует, устарела или охватывает не все страницы. См. результаты проверки домена.'}, None
    if not owners:
        yield {'code': 'unbound', 'title': 'Домен не привязан к приложению', 'source': 'Радар',
               'severity': 'info', 'detail': 'Уточните назначение домена и владельца.'}, None
    for app in owners:
        if not app['owner']:
            yield {'code': 'unowned', 'title': 'Не указан владелец приложения', 'source': 'Радар',
                   'subject': str(app['id']), 'severity': 'info', 'detail': app['name']}, None
    for route in data['routes']:
        for issue in route.pop('issues'):
            yield issue, route
    for tech in data['technologies']:
        base = {'requires': ['vm'], 'subject': tech['name'].casefold(), 'source': 'VM'}
        version = tech['version'] or 'версия неизвестна'
        label = f"{tech['name']} {version}"
        if tech.get('eol'):
            yield {**base, 'code': 'component_eol', 'title': 'Поддержка компонента завершена',
                   'severity': 'high', 'detail': label}, tech
        for f in tech['findings']:
            if f['status'] not in ('matched', 'review'):
                continue
            matched = f['status'] == 'matched'
            level = f.get('severity') or 'info'
            if level not in LEVELS:
                level = 'info'
            if f.get('kev'):
                level = 'critical'
            elif (f.get('epss') or 0) >= .5 and level in ('medium', 'low'):
                level = 'high'
            yield {**base, 'code': 'advisory', 'source': ' / '.join(f['sources']), 'matched': matched,
                   'subject': base['subject'] + '|' + f['id'], 'component': tech['name'],
                   'title': f"{f['id']} · {label}", 'severity': level if matched else 'info',
                   'detail': f['reason'] + (' · KEV' if f.get('kev') else '') +
                   (f" · EPSS {f['epss']:.1%}" if f.get('epss') is not None else '')}, tech


def _comparable(issue: Row, current: Row, ids: list[int]) -> bool:
    code = issue['code']
    if code in ('unowned', 'unbound', 'stale'):
        return True
    if issue['app_ids'] != ids:
        return False
    if (not current.get('comparable', current['scan_state'] == 'complete') or not current.get('scanner')
            or issue['scanner'] != current['scanner']):
        return False
    checks = {f.get('check') for f in current['facts']}
    target = issue.get('target')
    if code in ('advisory', 'component_eol'):
        if not target:
            return False
        rows = [t for t in current['technologies'] if t['name'].casefold() == issue['subject'].split('|')[0]
                and t['port'] == target['port'] and t['path'] == target['path']]
        if not rows:
            return False
        if code == 'component_eol':
            return all(t.get('eol') is False for t in rows)
        ident = issue['subject'].rsplit('|', 1)[1]
        return all(ident in t.get('outside_ids', []) for t in rows)
    if code.startswith('tls_'):
        return 'tls' in checks
    if not target:
        return 'nettrace' in checks and 'dns' in checks
    routes = [r for r in current['routes'] if all(r.get(k) == v for k, v in target.items())]
    if not routes or any(r.get('uncertain') for r in routes):
        return False
    needed = {'VM': 'vm', 'SBOM': 'sbom', 'Assets': 'assets', 'Wallarm': 'waf'}.get(issue['source'], 'nginx')
    if code == 'os_eol':
        needed = 'os'
    if code in ('version_mismatch', 'sbom_unmatched') and not any(
        t['name'].casefold() == issue['component'].casefold() and t['version']
        and t['port'] == target['port'] and t['path'] == target['path'] for t in current['technologies']
    ):
        return False
    return all(needed in {f.get('check') for f in r['facts']} for r in routes)


def _review(db: Session, signals: dict[str, Row], bindings: Bindings, now: dt.datetime) -> int:
    existing = {r.key: r for r in db.scalars(select(RadarIssue))}
    found: dict[str, tuple[bool, int]] = {}
    for name, data in signals.items():
        owners = [bindings.by_id[i] for i in bindings.ids(name)]
        for issue, item in _candidates(data, owners, now):
            target: Row | None = (
                {k: item[k] for k in ('port', 'path', 'address', 'uncertain') if k in item} if item else None
            )
            ids = bindings.ids(name, target)
            if issue['code'] == 'unowned':
                ids = [int(issue['subject'])]
            scope = scope_for(issue.get('requires', []))
            key = _identity(scope, name, issue['code'], issue.get('subject'), target, ids if target else [])
            priority = (bool(issue.get('matched')), LEVELS.index(issue['severity']))
            if key in found and found[key] >= priority:
                continue
            found[key] = priority
            row = existing.get(key)
            if row is None:
                row = RadarIssue(key=key, domain=name, scope=scope, first_seen=now)
                db.add(row)
                existing[key] = row
            row.data = {**issue, 'app_ids': ids, 'target': target, 'scanner': data.get('scanner')}
            row.frozen = False
            row.resolved_at = None
    for key, row in existing.items():
        if key in found or row.resolved_at is not None:
            continue
        current = signals.get(row.domain)
        row.frozen = not current or not _comparable(row.data, current, bindings.ids(row.domain, row.data['target']))
        if not row.frozen:
            row.resolved_at = now
    db.flush()
    for scope in db.scalars(select(RadarIssue.scope).distinct().order_by(RadarIssue.scope)).all():
        reconcile(db, 'radar', scope, ref=now.isoformat(), now=now, commit=False)
    return len(found)


def refresh(db: Session) -> dict[str, int]:
    from .application_signals import collect_signals
    from .application_threats import collect_technologies

    lock(db)
    if db.info.get('radar_package') or active_package(db) is not None:
        raise HTTPException(409, 'Пересчёт недоступен в диагностическом срезе')
    now = utcnow()
    bindings = Bindings([app_data(a) for a in db.scalars(select(RadarApplication))])
    names = sorted(set(db.scalars(registry_names())) | set(bindings.by_domain))
    technologies = collect_technologies(db, names)
    signals = jsonable_encoder(collect_signals(db, names, technologies))
    _observations(db, signals, now)
    for name, data in signals.items():
        data['technologies'] = jsonable_encoder(technologies.get(name, []))
    old = {a.domain: a for a in db.scalars(select(RadarDomainAssessment))}
    changes = recent_changes(db, names, now - dt.timedelta(days=7))
    for name, data in signals.items():
        if name in old:
            data.setdefault('network_changed_at', old[name].data.get('network_changed_at'))
        data['changed_at'] = max(data.get('network_changed_at') or '',
                                 changes[name].isoformat() if name in changes else '') or None
    _bulletin_changes({name: row.data for name, row in old.items()}, signals, now)
    total = _review(db, signals, bindings, now)
    for name, data in signals.items():
        for tech in data['technologies']:
            tech.pop('outside_ids', None)
        snapshot = old.pop(name, None)
        if snapshot is None:
            snapshot = RadarDomainAssessment(domain=name)
            db.add(snapshot)
        snapshot.data = data
        snapshot.calculated_at = now
    for snapshot in old.values():
        db.delete(snapshot)  # Derived current view only. History and analyst decisions survive.
    known = [t for rows in technologies.values() for t in rows if t.get('eol') is not None]
    outdated = len({(t['name'], t['version']) for t in known if t['eol']}) if known else None
    db.merge(RadarApplicationMetric(day=now.date(), at=now, outdated=outdated))
    db.commit()
    return {'domains': len(names), 'applications': len(bindings.by_id), 'issues': total}
