"""Prepare an issued scope; atomically retain report provenance and observations."""
import hashlib
import io
import json
import re
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import case, cast, func, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session
from sqlalchemy.sql import CompoundSelect, Select

from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.core.external_reports import MAX_TARGETS, ReportError, parse, timestamp
from api.modules.assets.external_scan_models import ExternalScanBundle as Bundle
from api.modules.assets.external_scan_models import ExternalScanImport as Import
from api.modules.assets.external_scan_models import ExternalScanResult as Result
from api.modules.assets.models import AssetExternalDomain as Domain
from api.timeutil import utcnow

FILES = ('browser_broker.py', 'page_discovery.py', 'web_resources.py', 'scanner.py', 'fingerprint.py', 'tls_info.py', 'replay_runner.py', 'config.safe.yaml',
         'requirements-orchestrator.txt', 'collect_bundle.py', 'start.sh', 'requirements-start.txt',
         'enthec-technologies.json', 'detector-versions.json', 'detector_bridge.py', 'LICENSE-Enthec-GPL-3.0.txt', 'retire-db.json', 'detector_adapter.cjs', 'retire-core.cjs', 'LICENSE-Retire-Apache-2.0.txt', 'LICENSE-Wappalyzer-GPL-3.0.txt', 'wappalyzer-core.cjs', 'browser_probes.js')
ROOT = Path('/opt/stools/web_stack_fingerprint')
if not ROOT.is_dir():
    ROOT = Path(__file__).resolve().parents[5] / 'ops/web_stack_fingerprint'


def prepare(db: Session, login: str):
    names = list(db.scalars(select(Domain.name).order_by(Domain.name).limit(MAX_TARGETS // 2 + 1)))
    if not names:
        raise ReportError('Нет внешних доменов. Сначала обновите DNS в External domains.')
    if len(names) > MAX_TARGETS // 2 or any(fqdn(name) != name for name in names):
        raise ReportError('Недопустимый список доменов или превышен лимит 10 000 доменов')
    contents = {name: (ROOT / name).read_bytes() for name in FILES}
    bundle_id = str(uuid.uuid4())
    manifest = {'schema': 'stools.external-domains.collection/v1', 'bundle_id': bundle_id,
                'created_at': utcnow().isoformat(), 'domains': names,
                'targets': [f'{scheme}://{name}/' for name in names for scheme in ('https', 'http')],
                'scanner_sha256': {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}}
    out = io.BytesIO()
    contents = {('start.sh' if name == 'start.sh' else 'scanner/' + name): data for name, data in contents.items()}
    contents['scanner/manifest.json'] = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
    contents['scanner/urls.txt'] = ('\n'.join(manifest['targets']) + '\n').encode()
    contents['README.txt'] = ('External domains\n\n'
        '1. Распакуйте весь архив на Kali Linux.\n2. Выполните ./start.sh\n'
        'Первый запуск устанавливает недостающие зависимости: могут понадобиться интернет и sudo.\n'
        'Скрипт показывает этап, текущий адрес, число обработанных адресов и время работы.\n'
        'Во время ожидания статус обновляется каждые 10 секунд.\n'
        '3. Загрузите external-domains-results-*.zip в Настройки / Radar / External domains.\n\n'
        'start.sh — запуск; scanner/ — служебные файлы, не изменяйте и не перемещайте их.\n'
        'Итоговый архив появится рядом со start.sh; рабочие данные остаются в scanner/runs/.\n'
        'Ctrl+C сохраняет частичные результаты. Повторный запуск создаёт новый отчёт.\n'
        'Проверяются выданные HTTP/HTTPS-адреса и подключённые ими скрипты с разрешённых CDN.\nУчётных данных в комплекте нет.\n').encode()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in contents.items():
            info = zipfile.ZipInfo(name); info.create_system = 3
            info.external_attr = (0o100755 if name == 'start.sh' else 0o100644) << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    db.add(Bundle(id=bundle_id, created_by=login, manifest=manifest))
    db.commit()
    return bundle_id, out.getvalue()


def import_reports(db: Session, data: bytes, filename: str, login: str):
    manifest, reports = parse(data)
    # Serialize same-bundle imports; a retry cannot create a second result set.
    bundle = db.scalar(select(Bundle).where(Bundle.id == manifest['bundle_id']).with_for_update())
    if bundle is None:
        raise ReportError('Задание не найдено. Подготовьте комплект в этом экземпляре STools.')
    if manifest.get('scanner_sha256') != bundle.manifest['scanner_sha256']:
        raise ReportError('Версия комплекта в отчёте не совпадает с выданным заданием')
    digest = hashlib.sha256(data).hexdigest()
    previous = db.scalar(select(Import).where(Import.bundle_id == bundle.id, Import.run_id == manifest['run_id']))
    metadata = {'manifest': manifest, 'reports': [{k: v for k, v in report.items() if k != 'sites'} for report in reports]}
    sites = [site for report in reports for site in report['sites']]
    allowed = set(bundle.manifest['targets'])
    if any(site['target'] not in allowed for site in sites):
        raise ReportError('В отчёте есть адреса, которых не было в подготовленном задании')
    if previous:
        old = list(db.scalars(select(Result.data).where(Result.import_id == previous.id).order_by(Result.target)))
        if previous.metadata_json != metadata or old != sorted(sites, key=lambda v: v['target']):
            raise ReportError('Отчёт с таким run_id уже загружен, но его содержимое отличается')
        return {'id': previous.id, 'unchanged': True, 'targets': len(old), 'domains': len({urlsplit(s['target']).hostname for s in old}), 'missing_targets': len(allowed) - len(old)}
    row = Import(bundle_id=bundle.id, run_id=manifest['run_id'], digest=digest, imported_by=login,
                 filename=filename, metadata_json=metadata)
    db.add(row); db.flush()
    db.add_all(Result(import_id=row.id, domain=urlsplit(site['target']).hostname, target=site['target'],
                      scanned_at=timestamp(site['started_at']), data=site) for site in sites)
    db.commit()
    return {'id': row.id, 'unchanged': False, 'targets': len(sites), 'domains': len({urlsplit(s['target']).hostname for s in sites}),
            'missing_targets': len(allowed) - len(sites)}


def registry_names() -> CompoundSelect[tuple[str]]:
    return select(Domain.name).union(select(Result.domain.label('name')))


def redirect_domain(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 4096:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
            return None
        _ = parsed.port  # Reject invalid port values as well as invalid hosts.
        name = parsed.hostname.rstrip('.').lower().encode('idna').decode('ascii')
        return name if 0 < len(name) <= 253 else None
    except (ValueError, UnicodeError):
        return None


def _redirect_links(db, groups):
    targets = {}
    for redirects in groups:
        for redirect in redirects if isinstance(redirects, list) else []:
            value = redirect.get('to_url') if isinstance(redirect, dict) else None
            if name := redirect_domain(value):
                targets[value] = name
    names = sorted(set(targets.values()))
    known = set()
    for offset in range(0, len(names), 500):
        batch = names[offset:offset + 500]
        known.update(db.scalars(select(Domain.name).where(Domain.name.in_(batch)).union(
            select(Result.domain).where(Result.domain.in_(batch))).limit(len(batch))))
    return {url: name for url, name in targets.items() if name in known}


def latest_ids() -> Select[tuple[int]]:
    return select(Result.id).distinct(Result.domain, Result.target).order_by(
        Result.domain, Result.target, Result.scanned_at.desc(), Result.id.desc())


def latest_observation_data(*, ids=None):
    pages = Result.data['pages']
    pages = case((func.jsonb_typeof(pages) == 'array', pages), else_=func.jsonb_build_array())
    reports = func.jsonb_build_array(Result.data).concat(pages)
    return select(Result.id, Result.domain, Result.target.label('source_target'), Result.scanned_at,
                  cast(func.jsonb_array_elements(reports), JSONB).label('report')).where(Result.id.in_(latest_ids() if ids is None else ids)).subquery()


def report_observations(item):
    yield {**item, 'source_target': item['data']['target']}
    for index, page in enumerate(item['data'].get('pages', [])):
        yield {**item, 'id': f"{item['id']}:page:{index}", 'data': page,
               'source_target': item['data']['target'], 'scanned_at': timestamp(page['started_at'])}


def _report_items(db, rows):
    items = [{'id': result.id, 'scanned_at': result.scanned_at, 'imported_at': imported.imported_at,
        'imported_by': imported.imported_by, 'filename': imported.filename, 'bundle_id': imported.bundle_id,
        'run_id': imported.run_id, 'data': result.data, 'report_metadata': imported.metadata_json['reports'],
        'collection_metadata': imported.metadata_json['manifest']}
        for result, imported in rows]
    return {'items': items, 'redirect_links': _redirect_links(db,
        [item['data']['http'].get('redirects', []) for item in items])}


def history(db, name, offset=0, *, report_id=None):
    ordering = (Result.scanned_at.desc(), Result.id.desc())
    if report_id is not None:
        ranks = select(Result.id, func.row_number().over(order_by=ordering).label('position')).where(
            Result.domain == name).subquery()
        position = db.scalar(select(ranks.c.position).where(ranks.c.id == report_id))
        if position is None:
            raise LookupError('Отчёт выбранного домена отсутствует')
        offset = (position - 1) // 10 * 10
    total = db.scalar(select(func.count()).select_from(Result).where(Result.domain == name))
    rows = db.execute(select(Result, Import).join(Import, Import.id == Result.import_id).where(Result.domain == name)
                      .order_by(*ordering).offset(offset).limit(10))
    return {'total': total, 'offset': offset, **_report_items(db, rows)}


def latest_reports(db, name):
    if not name:
        return {'items': [], 'related_items': [], 'redirect_links': {}}
    rows = db.execute(select(Result, Import).join(Import, Import.id == Result.import_id)
        .where(Result.id.in_(latest_ids().where(Result.domain == name))).order_by(Result.target))
    direct = _report_items(db, rows)
    direct['items'] = [page for item in direct['items'] for page in report_observations(item)]
    observed = latest_observation_data()
    report = observed.c.report
    # A successful observed final page, including a child page, can enrich its domain.
    candidates = select(observed.c.id, report['final_url'].as_string()).where(
        observed.c.domain != name, report['scan_status'].as_string().in_(('completed', 'partial')),
        report['http']['status_code'].as_integer() == 200,
        report['final_url'].as_string().op('~*')(r'^https?://' + re.escape(name) + r'\.?(?::[0-9]+)?(?:[/?#]|$)'))
    related_ids = {rid for rid, url in db.execute(candidates) if redirect_domain(url) == name}
    related = _report_items(db, db.execute(select(Result, Import).join(Import, Import.id == Result.import_id)
        .where(Result.id.in_(related_ids)).order_by(Result.scanned_at.desc(), Result.id.desc()))) if related_ids else {'items': []}
    items = [page for item in related['items'] for page in report_observations(item)
             if redirect_domain(page['data'].get('final_url')) == name
             and page['data']['scan_status'] in ('completed', 'partial') and page['data']['http'].get('status_code') == 200]
    links = _redirect_links(db, [item['data']['http'].get('redirects', []) for item in [*direct['items'], *items]])
    return {**direct, 'related_items': items, 'redirect_links': links}
