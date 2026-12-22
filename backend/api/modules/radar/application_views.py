"""Filter evidence by the caller's permissions *before* grouping, scoring or counting."""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from collections.abc import Iterator
from typing import Any

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.platform.findings.models import FindingState
from api.platform.services.access import Access, allows
from api.timeutil import utcnow

from .application_findings import readable, scope_for
from .application_service import LEVELS, Bindings, Row, app_data, stale
from .models import (
    RadarApplication,
    RadarApplicationMetric,
    RadarDomainAssessment,
    RadarDomainObservation,
    RadarIssue,
)

STATUS_FIELDS = 'scanned_at scan_state dns_state dns_at availability checks inbound last_success'
CHECKS = {'dns': 'DNS', 'tls': 'TLS', 'scan': 'Свежий сбор', 'scanfactory': 'ScanFactory',
          'nettrace': 'NetTrace', 'nginx': 'Маршрут nginx', 'waf': 'Режим WAF',
          'owner': 'Владельцы и подразделение', 'assets': 'Assets', 'vm': 'VM', 'sbom': 'SBOM',
          'ad': 'AD', 'ksc': 'KSC', 'binding': 'Связь с приложением'}
ACCESS = {'assets': ['assets'], 'vm': ['assets', 'vm'], 'sbom': ['assets', 'vm', 'ksc'],
          'ad': ['assets', 'ad'], 'ksc': ['assets', 'ksc']}
METRICS = (
    ('Домены', 'domains', ''), ('Приложения', 'apps', ''), ('Технологии', 'technologies', ''),
    ('Без приложения', 'domains', 'unbound'), ('Критические замечания', 'issues', 'critical'),
    ('Без владельца', 'apps', 'unowned'), ('Приложения с компонентами EoL', 'apps', 'outdated'),
    ('Приложения с ОС EoL', 'apps', 'eol'), ('Без полного анализа за 30 дней', 'domains', 'stale'),
    ('Изменения за 7 дней', 'domains', 'week'), ('Устранено за 30 дней', 'issues', 'resolved'),
)


def _risk(issues: list[Row], criticality: str) -> tuple[str | None, list[str]]:
    reasons = []
    level = 0
    for issue in issues:
        if issue['frozen'] or issue['severity'] == 'info' or issue['status'] in ('false_positive', 'resolved'):
            continue
        level = max(level, LEVELS.index(issue['severity']))
        reasons.append(issue['title'])
    if level and level < 4 and criticality == 'critical':
        level += 1
        reasons.append('Критичное приложение повышает приоритет на один уровень')
    return LEVELS[level] if level else None, list(dict.fromkeys(reasons))


def _project(record: Row, fields: str) -> Row:
    return {k: record.get(k) for k in fields.split()}


class Portfolio:
    def __init__(self, db: Session, access: Access):
        self.db = db
        self.now = utcnow()
        self.mask = readable(access)
        self.vm = allows(access, 'vm', 'read')
        self.bindings = Bindings([app_data(a) for a in db.scalars(select(RadarApplication).order_by(RadarApplication.id))])
        self.apps = self.bindings.by_id
        self.data = {d.domain: d.data for d in db.scalars(select(RadarDomainAssessment))}
        self.at = db.scalar(select(RadarApplicationMetric.at).order_by(RadarApplicationMetric.day.desc()).limit(1))
        self.issues: list[Row] = []
        self.by_domain: dict[str, list[Row]] = defaultdict(list)
        self.by_app: dict[int, list[Row]] = defaultdict(list)
        self.week = {d for d, v in self.data.items() if v.get('changed_at')
                     and dt.datetime.fromisoformat(v['changed_at']) >= self.now - dt.timedelta(days=7)}
        scopes = [i for i in range(16) if not i & ~self.mask]
        query = select(RadarIssue, FindingState).outerjoin(FindingState, (FindingState.module == 'radar')
            & (FindingState.scope_id == RadarIssue.scope) & (FindingState.key == RadarIssue.key)
        ).where(RadarIssue.scope.in_(scopes)).order_by(RadarIssue.domain, RadarIssue.key)
        for saved, state in db.execute(query):
            raw = saved.data
            refs = self.refs(raw['app_ids'])
            row = {**_project(raw, 'source code title detail severity'), 'key': saved.key, 'scope': saved.scope,
                   'module': 'radar', 'domain': saved.domain, 'apps': refs, 'frozen': saved.frozen,
                   'department': ', '.join(sorted({a['department'] for a in refs if a['department']})),
                   'status': state.status if state else ('resolved' if saved.resolved_at else 'new'),
                   'assignee': state.assignee if state else None, 'due': state.due_date if state else None,
                   'resolved_at': saved.resolved_at}
            self.issues.append(row)
            if not saved.resolved_at:
                self.by_domain[saved.domain].append(row)
                for app in refs:
                    self.by_app[app['id']].append(row)

    def refs(self, ids: list[int]) -> list[Row]:
        return [_project(self.apps[i], 'id name owner department') for i in ids if i in self.apps]

    def _facts(self, item: Row) -> list[Row]:
        return [_project(f, 'source label value at confirmed check') for f in item['facts']
                if not scope_for(f.get('requires', [])) & ~self.mask]

    def evidence(self, name: str, app_id: int | None) -> Row:
        data = self.data.get(name, {})
        routes, technologies = [], []
        for route in data.get('routes', []):
            if app_id is not None and app_id not in self.bindings.ids(name, route):
                continue
            routes.append({**_project(route, 'port path address status'), 'facts': self._facts(route)})
        for tech in data.get('technologies', []):
            if app_id is not None and app_id not in self.bindings.ids(name, tech):
                continue
            row = _project(tech, 'name version port path eol status source_domain scanned_at report_id')
            if not self.vm:
                row.update(eol=None, status='restricted')
            technologies.append(row)
        return {'domain': name, **_project(data, STATUS_FIELDS), 'facts': self._facts(data) if data else [],
                'routes': routes, 'technologies': technologies}

    def detail(self, *, domain: str | None = None, app_id: int | None = None) -> Row:
        record: Row
        if app_id is not None:
            if app_id not in self.apps:
                raise HTTPException(404, 'Приложение не найдено')
            app = self.apps[app_id]
            names = sorted({b['domain'] for b in app['bindings']})
            ids = [app_id]
            issues = self.by_app[app_id]
            record = {'app': app}
        else:
            if not domain or domain not in self.data and domain not in self.bindings.by_domain:
                raise HTTPException(404, 'Домен не найден в последнем расчёте')
            names = [domain]
            ids = self.bindings.ids(domain)
            issues = self.by_domain[domain]
            record = {'domain': domain}
        domains = [self.evidence(name, app_id) for name in names]
        owners = [self.apps[i] for i in ids]
        checked = []
        for item in domains:
            facts = item['facts']
            current = {f['check'] for f in facts if f.get('check')}
            if stale(self.data.get(item['domain'], {}), self.now):
                current.discard('scan')
            if item['routes']:
                current |= set.intersection(*({f['check'] for f in r['facts'] if f.get('check')} for r in item['routes']))
            checked.append(current)
        have = set.intersection(*checked) if checked else set()
        if names and owners:
            have.add('binding')
        if owners and all(a['owner'] and a['department'] and a['infrastructure_owner'] for a in owners):
            have.add('owner')
        applicable = {k for k in CHECKS if not scope_for(ACCESS.get(k, [])) & ~self.mask}
        missing = [v for k, v in CHECKS.items() if k in applicable - have]
        coverage = round(100 * len(have & applicable) / len(applicable))
        criticality = 'critical' if any(a['criticality'] == 'critical' for a in owners) else ''
        risk, factors = _risk(issues, criticality)
        if not risk and 'scan' in have and 'tls' in have and 'vm' in have:
            risk = 'info'
        return {**record, 'risk': risk, 'factors': factors, 'missing': missing, 'completeness': coverage,
                'issues_count': len(issues), 'issues': issues, 'domains': domains, 'apps': self.refs(ids), 'at': self.at}

    def summaries(self, view: str, technology: str = '') -> list[Row]:
        result = []
        is_app = view == 'apps'
        entries = (self.detail(app_id=i) for i in self.apps) if is_app else (self.detail(domain=d) for d in self.data)
        for detail in entries:
            if technology and not any(t['name'].casefold() == technology.casefold()
                                      for d in detail['domains'] for t in d['technologies']):
                continue
            score = _project(detail, 'risk completeness factors missing issues_count')
            if is_app:
                result.append({**detail['app'], **score})
            else:
                result.append({**_project(detail, 'domain apps'), **score,
                               **_project(self.data[detail['domain']], STATUS_FIELDS)})
        result.sort(key=lambda r: (-LEVELS.index(r['risk'] or 'info'), r.get('domain', r.get('name', '')).casefold()))
        return result

    def threats(self, bulletin: str) -> list[Row]:
        if not self.vm:
            raise HTTPException(403, 'Сопоставление требует доступа к VM')
        if bulletin:
            from .application_threats import collect_technologies
            components = collect_technologies(self.db, list(self.data), bulletin)
        else:
            components = {k: d['technologies'] for k, d in self.data.items()}
        entries = []
        for domain, rows in components.items():
            for tech in rows:
                for f in tech['findings']:
                    entries.append({**_project(f, 'id aliases sources status reason severity kev epss change changed_at'),
                        **_project(tech, 'name version port path source_domain scanned_at report_id'), 'domain': domain,
                        'apps': self.refs(self.bindings.ids(domain, tech))})
        return sorted(entries, key=lambda x: (x['changed_at'] or '', LEVELS.index(x['severity'] or 'info')), reverse=True)

    def matches(self, view: str, item: Row, choice: str) -> bool:
        if view == 'issues':
            if choice == 'resolved':
                when = item['resolved_at']
                return bool(when and when.replace(tzinfo=when.tzinfo or dt.UTC) >= self.now - dt.timedelta(days=30)
                            and item['status'] == 'resolved')
            if item['resolved_at']:
                return False
            if choice == 'critical':
                return item['severity'] == 'critical' and item['status'] != 'false_positive' and not item['frozen']
            return not choice or item['status'] == choice
        if not choice:
            return True
        if view == 'threats':
            return choice in (item['status'], item['change'])
        if view == 'domains':
            if choice == 'week':
                return item['domain'] in self.week
            if choice == 'stale':
                return stale(self.data[item['domain']], self.now)
            return choice == 'unbound' and not item['apps']
        if choice == 'unowned':
            return not item['owner']
        if choice in ('outdated', 'eol'):
            code = 'component_eol' if choice == 'outdated' else 'os_eol'
            return any(i['code'] == code and not i['frozen'] for i in self.by_app[item['id']])
        return bool(item['risk'] == choice)

    def summary(self) -> Row:
        buckets = {'apps': self.summaries('apps'), 'domains': self.summaries('domains'), 'issues': self.issues}
        metrics = []
        for label, view, choice in METRICS:
            if choice == 'outdated' and not self.vm or choice == 'eol' and not self.mask & 1:
                continue
            if view == 'technologies':
                count = len({t['name'].casefold() for d in self.data.values() for t in d['technologies']})
            else:
                count = sum(self.matches(view, r, choice) for r in buckets[view])
            metrics.append({'label': label, 'view': view, 'filter': choice, 'count': count})
        trend = []
        if self.vm:
            m = RadarApplicationMetric
            trend = [{'date': r.day, 'count': r.outdated} for r in self.db.scalars(select(m).where(
                m.outdated.is_not(None)).order_by(m.day.desc()).limit(90))][::-1]
        return {'metrics': metrics, 'at': self.at, 'can_vm': self.vm, 'trend': trend}

    def sample(self, name: str, sample: int) -> Row:
        row = self.db.get(RadarDomainObservation, sample)
        if not row or row.domain != name:
            raise HTTPException(404, 'Снимок домена отсутствует')
        return {'id': sample, 'kind': row.kind, 'at': row.at, 'values': row.values}


def includes(row: Row, term: str) -> bool:
    def values(value: Any) -> Iterator[str]:
        if isinstance(value, dict):
            for k, v in value.items():
                if k not in ('key', 'resolved_at'):
                    yield from values(v)
        elif isinstance(value, list):
            for v in value:
                yield from values(v)
        elif isinstance(value, str):
            yield value.casefold()
    return any(term in value for value in values(row))
