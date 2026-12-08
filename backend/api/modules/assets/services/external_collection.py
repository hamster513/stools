"""Prepare an issued scope; atomically retain report provenance and observations."""
import hashlib
import io
import json
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import cast, func, select
from sqlalchemy.dialects.postgresql import JSONPATH
from sqlalchemy.orm import Session

from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.core.external_reports import MAX_TARGETS, ReportError, parse, timestamp
from api.modules.assets.external_scan_models import ExternalScanBundle as Bundle
from api.modules.assets.external_scan_models import ExternalScanImport as Import
from api.modules.assets.external_scan_models import ExternalScanResult as Result
from api.modules.assets.models import AssetExternalDomain as Domain
from api.timeutil import utcnow

FILES = ('scanner.py', 'fingerprint.py', 'tls_info.py', 'replay_runner.py', 'config.safe.yaml',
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
        '3. Загрузите external-domains-results-*.zip в Настройки / Assets / External domains.\n\n'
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


def _redirect_links(db, groups):
    targets = {}
    for redirects in groups:
        for redirect in redirects if isinstance(redirects, list) else []:
            value = redirect.get('to_url') if isinstance(redirect, dict) else None
            if not isinstance(value, str) or len(value) > 4096:
                continue
            try:
                parsed = urlsplit(value)
                if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
                    continue
                _ = parsed.port  # Reject invalid port values as well as invalid hosts.
                name = parsed.hostname.rstrip('.').lower().encode('idna').decode('ascii')
                if len(name) <= 253:
                    targets[value] = name
            except (ValueError, UnicodeError):
                continue
    names = sorted(set(targets.values()))
    known = set()
    for offset in range(0, len(names), 500):
        batch = names[offset:offset + 500]
        known.update(db.scalars(select(Domain.name).where(Domain.name.in_(batch)).union(
            select(Result.domain).where(Result.domain.in_(batch))).limit(len(batch))))
    return {url: name for url, name in targets.items() if name in known}


def latest(db, names):
    if not names:
        return {}
    stmt = select(Result.domain, Result.id, Result.target, Result.scanned_at,
        Result.data['scan_status'].as_string().label('status'),
        Result.data['http']['status_code'].as_integer().label('http_status'),
        Result.data['skip_reason'].as_string().label('skip_reason'),
        func.jsonb_path_query_array(Result.data, cast('$.http.redirects[0 to 2]', JSONPATH)).label('redirects'),
        func.jsonb_array_length(func.jsonb_path_query_array(Result.data,
            cast('$.tls.subject_alt_names[*]', JSONPATH))).label('certificate_names_count'),
        Result.data['tls']['subject_alt_names_truncated'].label('certificate_names_truncated'),
        func.jsonb_path_query_array(Result.data, cast('$.technologies[0 to 9]', JSONPATH)).label('technologies'))
    stmt = stmt.where(Result.domain.in_(names)).distinct(Result.domain, Result.target).order_by(
        Result.domain, Result.target, Result.scanned_at.desc(), Result.id.desc())
    values = {}
    rows = list(db.execute(stmt).mappings())
    links = _redirect_links(db, [row['redirects'] for row in rows])
    for row in rows:
        item = {k: v for k, v in row.items() if k != 'domain'}
        item['redirect_links'] = {value['to_url']: links[value['to_url']] for value in row['redirects']
            if isinstance(value, dict) and isinstance(value.get('to_url'), str) and value['to_url'] in links}
        values.setdefault(row['domain'], []).append(item)
    return values


def history(db, name, offset=0):
    total = db.scalar(select(func.count()).select_from(Result).where(Result.domain == name))
    rows = db.execute(select(Result, Import).join(Import, Import.id == Result.import_id).where(Result.domain == name)
                      .order_by(Result.scanned_at.desc(), Result.id.desc()).offset(offset).limit(10))
    items = [{'id': result.id, 'imported_at': imported.imported_at,
        'imported_by': imported.imported_by, 'filename': imported.filename, 'bundle_id': imported.bundle_id,
        'run_id': imported.run_id, 'data': result.data, 'report_metadata': imported.metadata_json['reports'],
        'collection_metadata': imported.metadata_json['manifest']}
        for result, imported in rows]
    return {'total': total, 'items': items, 'redirect_links': _redirect_links(db,
        [item['data']['http'].get('redirects', []) for item in items])}
