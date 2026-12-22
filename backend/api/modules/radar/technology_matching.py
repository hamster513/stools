"""Read-only assessment against the installed VM feeds, evaluated once per product/version."""
import json
import re
from collections import defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from api.modules.vm.core.ghsa_versions import match_package
from api.modules.vm.core.software_match import evaluate, iter_products
from api.modules.vm.ghsa_models import VmRefGhsa, VmRefGhsaPackage
from api.modules.vm.services.ghsa_mapping import canonical_finding_ids
from api.modules.vm.services.software import candidate_records, nvd_ready

# Explicit scanner signatures only. Do not derive npm package names or guess a CPE vendor by substring.
NPM = {
    'jquery': 'jquery', 'jquery ui': 'jquery-ui', 'jquery migrate': 'jquery-migrate',
    'jquery-validation': 'jquery-validation', 'bootstrap': 'bootstrap', 'core-js': 'core-js',
    'angularjs': 'angular', 'react': 'react', 'react-dom': 'react-dom', 'react router': 'react-router',
    'react-is': 'react-is', 'vue.js': 'vue', 'swiper': 'swiper', 'highcharts': 'highcharts',
    'select2': 'select2', 'lodash': 'lodash', 'moment.js': 'moment', 'protobufjs': 'protobufjs',
    'axios': 'axios', 'modernizr': 'modernizr', 'styled-components': 'styled-components',
    'backbone.js': 'backbone', 'underscore.js': 'underscore', 'd3': 'd3',
}
CPE = {
    'jquery': (('jquery', 'jquery'),), 'jquery ui': (('jqueryui', 'jquery_ui'),),
    'jquery-validation': (('jqueryvalidation', 'jquery_validation'),),
    'bootstrap': (('getbootstrap', 'bootstrap'),), 'react': (('facebook', 'react'),),
    'swiper': (('swiperjs', 'swiper'),), 'highcharts': (('highcharts', 'highcharts'),),
    'axios': (('axios', 'axios'),), 'select2': (('select2', 'select2'),),
    'angularjs': (('angularjs', 'angularjs'),), 'lodash': (('lodash', 'lodash'),),
    'moment.js': (('momentjs', 'moment'),), 'protobufjs': (('protobufjs_project', 'protobufjs'),),
    'nginx': (('f5', 'nginx'), ('nginx', 'nginx')), 'php': (('php', 'php'), ('php_group', 'php')),
    'apache http server': (('apache', 'http_server'),), 'wordpress': (('wordpress', 'wordpress'),),
    'node.js': (('nodejs', 'node.js'),),
}


Advisory = tuple[str, str, Any, bool]


def _advisories(db: Session, names: list[str]) -> tuple[dict[str, bool], dict[str, list[Advisory]], dict[str, str]]:
    # The diagnostic dataset has no complete VM catalogues. Never fall through to the live database.
    references = {'ghsa': db.scalar(select(VmRefGhsa.ghsa_id).where(
        VmRefGhsa.withdrawn.is_(None)).limit(1)) is not None, 'nvd': nvd_ready(db)}
    advisories: dict[str, list[Advisory]] = defaultdict(list)
    packages = {NPM[name]: name for name in names if name in NPM}
    if packages and references['ghsa']:
        package = VmRefGhsaPackage
        stmt = select(package.name, package.ghsa_id, package.ranges, package.versions, VmRefGhsa.reviewed).join(
            VmRefGhsa).where(package.ecosystem == 'npm', package.name.in_(packages), VmRefGhsa.withdrawn.is_(None))
        for name, ghsa_id, ranges, versions, reviewed in db.execute(stmt):
            # GHSA exports npm boundaries as ECOSYSTEM events. Reuse VM's strict SemVer parser,
            # which leaves malformed and unsupported ranges unevaluated.
            rules = [{**r, 'type': 'SEMVER'} if r.get('type') == 'ECOSYSTEM' else r for r in ranges]
            values = {'name': name, 'ecosystem': 'npm', 'ranges': rules, 'versions': versions}
            advisories[packages[name]].append((ghsa_id, 'GHSA', values, reviewed))
    keys = {key: name for name in names for key in CPE.get(name, ())}
    if keys and references['nvd']:
        for cve, raw in db.execute(candidate_records(list(keys))):
            configs = json.loads(raw)
            for name in {keys[key] for key in iter_products(configs) if key in keys}:
                advisories[name].append((cve, 'NVD', configs, True))
    aliases = canonical_finding_ids(db, (uid for records in advisories.values() for uid, *_ in records))
    return references, advisories, aliases


def _check(key: str, version: str, records: list[Advisory], aliases: dict[str, str],
           uncertain: bool) -> tuple[list[dict[str, Any]], list[str]]:
    grouped: dict[str, list[tuple[str, str, bool | None, bool, str]]] = defaultdict(list)
    for uid, source, rule, reviewed in records:
        if source == 'GHSA':
            result = match_package(rule, ecosystem='npm', name=NPM[key], version=version)
            if result is None:
                reason = 'Диапазон версий GHSA требует проверки.'
            else:
                reason = f'npm/{NPM[key]} {version} входит в диапазон GHSA.'
        else:
            check = evaluate({'name': key, 'version': version}, rule, [], target_keys=CPE[key], environment={})
            result = {'affected': True, 'not_affected': False, 'unknown': None}[check['state']]
            reason = 'Совпали продукт и версия по CPE NVD.' if result else 'Условия NVD подтверждены частично.'
        if not reviewed:
            reason += ' Карточка GHSA без проверки GitHub.'
        grouped[aliases[uid]].append((uid, source, result, reviewed, reason))

    findings = []
    outside = []
    for identifier, rows in sorted(grouped.items()):
        results = {r[2] for r in rows}
        if results == {False}:
            if not uncertain and all(r[3] for r in rows):
                outside.append(identifier)
            continue
        positive = any(affected and reviewed for _, _, affected, reviewed, _ in rows)
        # A GHSA can contain several alternative ranges for the same package.
        by_source: dict[str, set[bool | None]] = defaultdict(set)
        for _, source, affected, _, _ in rows:
            by_source[source].add(affected)
        disagreement = True in results and {False} in by_source.values()
        status = 'matched' if positive and not uncertain and not disagreement else 'review'
        reasons = sorted({reason for _, _, result, _, reason in rows if result is not False})
        if disagreement:
            reasons.append('Диапазоны GHSA и NVD расходятся.')
        findings.append({'id': identifier, 'aliases': sorted({r[0] for r in rows} - {identifier}),
                         'sources': sorted({r[1] for r in rows}), 'status': status, 'reason': ' '.join(reasons)})
    return findings, outside


def assess(db: Session, grouped: dict[str, dict[str, Any]], include_vm: bool,
           *, bulletin: str | None = None, collect_outside: bool = False) -> dict[str, bool] | None:
    references: dict[str, bool] | None = None
    if include_vm:
        keys = [key for key, entry in grouped.items() if bulletin or any(r['version'] for r in entry['rows'].values())]
        references, advisories, aliases = _advisories(db, keys)
        if bulletin:
            canonical = canonical_finding_ids(db, [bulletin])[bulletin]
            for key, records in advisories.items():
                advisories[key] = [r for r in records if aliases[r[0]] == canonical]
    cache: dict[tuple[str, str, bool], tuple[list[dict[str, Any]], list[str]]] = {}
    for key, entry in grouped.items():
        if bulletin and include_vm and not advisories[key]:
            entry['rows'].clear()
            continue
        for row in entry['rows'].values():
            version = row['version']
            inferred = row.pop('inferred')
            row.update(status='unknown', findings=[])
            if references is None:
                row['status'] = 'restricted'
                row['reason'] = ('Справочники VM для диагностического среза недоступны.'
                                 if db.info.get('radar_package') else 'Для сопоставления нужен доступ к VM.')
                continue
            if not version and not bulletin:
                row['reason'] = 'Версия не определена.'
                continue
            if key not in CPE and key not in NPM:
                row['reason'] = 'Нет однозначной связи с пакетом npm или продуктом CPE.'
                continue
            unavailable = ((key in NPM and not references['ghsa']) or (key in CPE and not references['nvd']))
            if not advisories[key] and unavailable:
                row['reason'] = 'Нужный справочник отсутствует или загружен не полностью.'
                continue
            uncertain = row['conflict'] or inferred or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){2,3}', version or '')
            identity = key, version, uncertain
            if identity not in cache:
                hits, outside = _check(key, version, advisories[key], aliases, uncertain) if version else ([], [])
                if bulletin and not hits:
                    records = advisories[key]
                    ident = aliases[records[0][0]]
                    status = 'unknown' if not version else (
                        'review' if unavailable or ident not in outside else 'outside')
                    reasons = {'unknown': 'Версия не определена.',
                               'review': 'Нужна проверка версии, источника или полноты справочников.',
                               'outside': 'Версия вне диапазона выбранного бюллетеня.'}
                    hits = [{'id': ident, 'aliases': sorted({r[0] for r in records} - {ident}),
                             'sources': sorted({r[1] for r in records}), 'status': status, 'reason': reasons[status]}]
                cache[identity] = hits, outside
            row['findings'], outside = cache[identity]
            if collect_outside and not unavailable:
                row['outside_ids'] = outside
            if bulletin:
                finding = row['findings'][0]
                row.update(status='no_match' if finding['status'] == 'outside' else finding['status'],
                           reason=finding['reason'])
                continue
            if any(f['status'] == 'matched' for f in row['findings']):
                row.update(status='matched', reason='Версия попадает в уязвимый диапазон. Требуется проверка применимости.')
            elif row['findings'] or uncertain or unavailable:
                if row['findings']:
                    row['status'] = 'review'
                if row['conflict']:
                    row['reason'] = 'Обнаружены противоречивые версии компонента.'
                elif inferred:
                    row['reason'] = 'Компонент определён по косвенным признакам.'
                elif uncertain:
                    row['reason'] = 'Нужно уточнить формат или полноту версии.'
                elif unavailable:
                    row['reason'] = 'Нужный справочник отсутствует или загружен не полностью.'
                else:
                    row['reason'] = 'Проверьте условия применимости по карточке уязвимости.'
            else:
                row.update(status='no_match', reason='Совпадений по версии в локальных справочниках нет.')
    return references
