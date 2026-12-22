"""Technology inventory built from the latest observations of each HTTP(S) entry point."""
from collections import defaultdict
from collections.abc import Collection
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from api.modules.assets.core.external_reports import ReportError, timestamp
from api.modules.assets.services.external_collection import (
    latest_observation_data,
    redirect_domain,
    registry_names,
)
from api.modules.radar.technology_matching import assess

# Only aliases of the same component. In particular react-dom and React stay distinct.
ALIASES = {'jquery-ui': 'jQuery UI', 'jquery ui': 'jQuery UI', 'jquery': 'jQuery',
           'jquery-migrate': 'jQuery Migrate', 'jquery migrate': 'jQuery Migrate',
           'moment': 'Moment.js', 'moment.js': 'Moment.js', 'vue': 'Vue.js', 'vue.js': 'Vue.js'}
EVIDENCE = {'file': 'Файл', 'source_map': 'Карта исходного кода', 'runtime': 'Библиотека в браузере',
            'page_signature': 'Признак страницы', 'dom': 'Элемент страницы'}


def _name(value: object) -> str:
    name = value.strip() if isinstance(value, str) else ''
    return ALIASES.get(name.casefold(), name)


def _values(raw: object) -> list[Any]:
    return raw if isinstance(raw, list) else []


def _version(value: object) -> str | None:
    if isinstance(value, str) and len(value) <= 256:
        value = value.strip()
        if value.casefold() not in ('', '-', '*', 'unknown', 'n/a', 'неизвестно'):
            return value
    return None


def _display_url(value: object) -> str:
    if not isinstance(value, str) or not redirect_domain(value):
        return ''
    return urlsplit(value)._replace(query='', fragment='').geturl()


def _source(value: object) -> str:
    if not isinstance(value, str):
        return ''
    if '://' in value:
        return _display_url(value)[:80]
    return value.partition('?')[0].partition('#')[0][:80]


def _proofs(technology: dict[str, Any]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    by_version: dict[str, set[str]] = defaultdict(set)
    resources: dict[str, set[str]] = defaultdict(set)
    for proof in _values(technology.get('version_observations')) + _values(technology.get('evidence')):
        if not isinstance(proof, dict) or not (version := _version(proof.get('version'))):
            continue
        kind = proof.get('kind')
        label = EVIDENCE.get(kind, 'Признак версии') if isinstance(kind, str) else 'Признак версии'
        resource = proof.get('resource')
        if isinstance(resource, str) and (display := _display_url(resource)):
            # Keep distinct versioned URLs for conflict checks, never return the query string.
            resources[resource].add(version)
            label += ' · ' + display
        if display := _display_url(proof.get('map')):
            label += ' · ' + display
        if source := _source(proof.get('source')):
            label += ' · ' + source
        by_version[version].add(label)
    return by_version, resources


def _inventory(db: Session, domain: str, technology: str = '', *,
               routes: bool = False) -> dict[str, dict[str, Any]]:
    registered = set(db.scalars(registry_names()))
    observed = latest_observation_data()
    report = observed.c.report
    stmt = select(observed.c.id, observed.c.domain, observed.c.scanned_at, report['target'].as_string(),
                  report['final_url'].as_string(), report['http']['status_code'].as_integer(),
                  report['started_at'].as_string(), report['technologies']).where(report['scan_status'].as_string().in_(('completed', 'partial')))
    grouped: dict[str, dict[str, Any]] = {}
    resource_versions: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    domain = domain.strip().casefold().rstrip('.')
    wanted = _name(technology).casefold()
    rows = db.execute(stmt.execution_options(yield_per=100))
    try:
        for report_id, source, scanned, target, final_url, code, started, technologies in rows:
            destination = redirect_domain(final_url)
            if destination not in registered or (destination != source and code != 200) or (domain and destination != domain):
                continue
            if routes:
                page = urlsplit(final_url)
                port, path = page.port or (443 if page.scheme == 'https' else 80), page.path or '/'
            try:
                scanned = timestamp(started)
            except ReportError:
                pass  # Older reports may carry only the scan timestamp of the entry point.
            for tech in _values(technologies):
                if not isinstance(tech, dict):
                    continue
                name = _name(tech.get('name'))
                key = name.casefold()
                if not key or key == 'hsts' or (wanted and key != wanted):
                    continue
                category = tech.get('category')
                if not isinstance(category, str) or category == 'unknown':
                    category = None
                entry = grouped.setdefault(key, {'name': name, 'category': category, 'rows': {}})
                if not entry['category']:
                    entry['category'] = category
                proofs, resources = _proofs(tech)
                for resource, values in resources.items():
                    resource_versions[key, destination, resource].update(values)
                conflicts = {v for raw in _values(tech.get('version_conflicts')) if (v := _version(raw))}
                versions = {v for raw in [tech.get('version'), *_values(tech.get('versions'))] if (v := _version(raw))}
                versions.update(conflicts)
                versions.update(proofs)
                if conflicts and (primary := _version(tech.get('version'))):
                    conflicts.add(primary)
                for version in versions or (None,):
                    identity = (destination, version, port, path) if routes else (destination, version)
                    row = entry['rows'].setdefault(identity, {
                        'domain': destination, 'version': version, 'conflict': False,
                        'observations': [], 'inferred': True, 'resources': set()})
                    row['conflict'] |= version in conflicts or (len(versions) > 1 and not proofs)
                    row['inferred'] &= tech.get('inferred') is True
                    row['resources'].update(r for r, values in resources.items() if version in values)
                    if routes and ('scanned_at' not in row or scanned > row['scanned_at']):
                        row.update(port=port, path=path, report_id=report_id, source_domain=source, scanned_at=scanned)
                    if wanted:
                        evidence = sorted(proofs.get(version or '', set())) or [
                            s for raw in _values(tech.get('sources')) if (s := _source(raw))]
                        row['observations'].append({'target': _display_url(target or final_url),
                            'final_url': _display_url(final_url), 'source_domain': source,
                            'scanned_at': scanned, 'report_id': report_id, 'evidence': evidence})
    finally:
        rows.close()
    for key, entry in grouped.items():
        for row in entry['rows'].values():
            row['conflict'] |= any(len(resource_versions[key, row['domain'], r]) > 1 for r in row.pop('resources'))
    return grouped


def _without_version(rows: Collection[dict[str, Any]]) -> set[str]:
    return {r['domain'] for r in rows} - {r['domain'] for r in rows if r['version']}


def _has_status(row: dict[str, Any], status: str) -> bool:
    if status == 'unknown':
        return row['status'] == 'unknown' or not row['version']
    return any(f['status'] == status for f in row['findings'])


def technology_list(db: Session, include_vm: bool, *, q: str = '', domain: str = '', status: str | None = None,
                    offset: int = 0, limit: int = 50) -> dict[str, Any]:
    grouped = _inventory(db, domain)
    search = q.strip().casefold()
    if search:
        grouped = {key: entry for key, entry in grouped.items() if search in key or any(
            search in host or search in (version or '').casefold() for host, version in entry['rows'])}
    references = assess(db, grouped, include_vm)
    items: list[dict[str, Any]] = []
    for entry in grouped.values():
        rows = list(entry['rows'].values())
        matched = {f['id'] for row in rows for f in row['findings'] if f['status'] == 'matched'}
        review = {f['id'] for row in rows for f in row['findings'] if f['status'] == 'review'}
        unknown = any(_has_status(row, 'unknown') for row in rows)
        if ((status == 'unknown' and not unknown) or (status == 'matched' and not matched)
                or (status == 'review' and not review)):
            continue
        items.append({'name': entry['name'], 'category': entry['category'],
            'domains': len({r['domain'] for r in rows}),
            'versions': sorted({r['version'] for r in rows if r['version']}),
            'unknown_domains': len(_without_version(rows)), 'unknown': unknown,
            'matched': len(matched) if include_vm else None, 'review': len(review) if include_vm else None})
    items.sort(key=lambda i: (-i['domains'], i['name'].casefold()))
    return {'items': items[offset:offset + limit], 'total': len(items), 'vm_access': include_vm, 'references': references}


def technology_detail(db: Session, include_vm: bool, *, technology: str, domain: str = '', version: str | None = None,
                      unknown_version: bool = False, status: str | None = None, offset: int = 0, limit: int = 50) -> dict[str, Any]:
    grouped = _inventory(db, domain, technology)
    entry = grouped.get(_name(technology).casefold(), {'name': technology, 'rows': {}})
    without_version = _without_version(entry['rows'].values())
    entry['rows'] = {key: row for key, row in entry['rows'].items()
                     if (version is None or row['version'] == version)
                     and (not unknown_version or row['domain'] in without_version)}
    references = assess(db, grouped, include_vm)
    keys = sorted((key for key, row in entry['rows'].items() if not status or _has_status(row, status)),
                  key=lambda pair: (pair[0], pair[1] or ''))
    items = [entry['rows'][key] for key in keys[offset:offset + limit]]
    for item in items:
        item['observations'].sort(key=lambda o: (o['scanned_at'], o['report_id'], o['target']), reverse=True)
    return {'name': entry['name'], 'items': items, 'total': len(keys), 'vm_access': include_vm, 'references': references}
