import datetime as dt
import io
import json
import stat
import sys
import uuid
import zipfile

import pytest
from sqlalchemy import func, select

from api.modules.assets.core.external_reports import MAX_REPORT, ReportError, parse
from api.modules.assets.external_scan_models import ExternalScanImport, ExternalScanResult
from api.modules.assets.models import AssetExternalDomain, AssetExternalDomainIp
from api.modules.assets.services import external_collection
from api.timeutil import utcnow


def zip_bytes(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, value in entries:
            z.writestr(name, json.dumps(value).encode() if isinstance(value, dict) else value)
    return out.getvalue()


def site(target, at=None, **kw):
    now = (at or utcnow()).isoformat()
    return dict(input_index=0, target=target, final_url=target, scan_status='completed', skip_reason=None,
        http={'status_code': 200, 'title': '<script>alert(1)</script>', 'server': 'nginx', 'redirects': []},
        tls={'verification_status': 'verified', 'certificate': {'issuer': 'Example CA'}},
        technologies=[{'name': 'nginx', 'version': '1.26', 'confidence_score': 70, 'sources': ['whatweb'], 'evidence': []}],
        unknown_components=['backend'], scan_metrics={'http_requests': 1, 'bytes_downloaded': 42},
        tools={'whatweb': {'version': '0.5.5'}}, resource_requests=[], errors=[], started_at=now, finished_at=now, **kw)


def result(bundle, sites, run_id=None):
    now = utcnow().isoformat()
    manifest = {'schema': 'stools.external-domains.results/v1', 'bundle_id': bundle['bundle_id'],
                'run_id': run_id or str(uuid.uuid4()), 'scanner_sha256': bundle['scanner_sha256'], 'reports': ['reports/0001.json']}
    report = {'schema_version': '1.0', 'scan_id': str(uuid.uuid4()), 'started_at': now,
              'finished_at': now, 'scan_status': 'completed', 'http_requests': 1, 'bytes_downloaded': 42, 'sites': sites}
    return manifest, report


def upload(client, manifest, report):
    return client.post('/api/assets/external-domains/collection/import', files={'file': ('results.zip',
        zip_bytes([('manifest.json', manifest), ('reports/0001.json', report)]), 'application/zip')})


@pytest.fixture
def scope(db_session, client_as):
    now = utcnow()
    db_session.add(AssetExternalDomain(name='web.example.org', dns={'zone': 'example.org', 'records': {}, 'errors': []},
        sources=[{'hostname': 'private-origin', 'snapshot_id': 123}], checked_at=now, verified_at=now, partial=False))
    db_session.flush()
    db_session.add(AssetExternalDomainIp(domain='web.example.org', address='8.8.8.8'))
    db_session.commit()
    writer = client_as({'assets': 'write'})
    response = writer.post('/api/assets/external-domains/collection/prepare')
    assert response.status_code == 200, response.text[:200]
    with zipfile.ZipFile(io.BytesIO(response.content)) as z:
        assert {name.split('/')[0] for name in z.namelist()} == {'start.sh', 'README.txt', 'scanner'}
        assert {'start.sh' if name == 'start.sh' else 'scanner/' + name for name in external_collection.FILES} <= set(z.namelist())
        assert not any(name.endswith('report.schema.json') for name in z.namelist())
        assert z.getinfo('start.sh').external_attr >> 16 & 0o111
        manifest = json.loads(z.read('scanner/manifest.json'))
        assert z.read('scanner/urls.txt').decode().splitlines() == ['https://web.example.org/', 'http://web.example.org/']
        assert 'private-origin' not in response.content.decode('latin1')
    return manifest, writer


def test_prepare_empty_rights_and_complete_import(scope, db_session, client_as):
    bundle, writer = scope
    manifest, report = result(bundle, [site(t) for t in bundle['targets']])
    uploaded = upload(writer, manifest, report)
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()['domains'] == 1 and uploaded.json()['targets'] == 2
    assert uploaded.json()['missing_targets'] == 0
    assert upload(writer, manifest, report).json()['unchanged'] is True
    assert db_session.scalar(select(func.count()).select_from(ExternalScanImport)) == 1
    assert db_session.scalar(select(func.count()).select_from(ExternalScanResult)) == 2
    reader = client_as({'assets': 'read'})
    assert reader.post('/api/assets/external-domains/collection/prepare').status_code == 403
    assert upload(reader, manifest, report).status_code == 403
    registry = reader.get('/api/assets/external-domains').json()
    assert registry['items'][0]['sources'] == []
    assert len(registry['items'][0]['scans']) == 2
    history = reader.get('/api/assets/external-domains/web.example.org/reports').json()
    assert history['total'] == 2
    assert history['items'][0]['data']['tls']['certificate']['issuer'] == 'Example CA'
    assert history['items'][0]['data']['http']['title'] == '<script>alert(1)</script>'
    assert reader.get('/api/assets/external-domains/collection').json()['imports'][0]['filename'] == 'results.zip'
    denied = client_as({'assets': 'deny'})
    assert denied.get('/api/assets/external-domains/web.example.org/reports').status_code == 403


def test_previous_flat_kit_reports_still_import(scope, db_session):
    bundle, writer = scope
    bundle = {**bundle, 'scanner_sha256': {**bundle['scanner_sha256'], 'report.schema.json': '0' * 64}}
    issued = db_session.get(external_collection.Bundle, bundle['bundle_id'])
    issued.manifest = bundle
    db_session.commit()
    manifest, report = result(bundle, [site(t) for t in bundle['targets']])
    response = upload(writer, manifest, report)
    assert response.status_code == 200, response.text
    assert response.json()['targets'] == 2


def test_redirect_registry_links_full_certificate_and_exact_navigation(scope, db_session):
    bundle, writer = scope
    now = utcnow()
    for name in ('main.example.net', 'old.main.example.net'):
        db_session.add(AssetExternalDomain(name=name, dns={}, sources=[], checked_at=now, verified_at=now, partial=False))
    db_session.commit()
    names = [f'site-{i}.example.org' for i in range(65)] + ['*.example.net']
    item = site(bundle['targets'][0])
    item.update(scan_status='skipped', skip_reason='redirect_out_of_scope',
        tls={'subject_alt_names': names, 'subject_alt_names_truncated': False})
    item['http'].update(status_code=302, redirects=[
        {'status_code': 302, 'to_url': 'https://MAIN.example.net/landing', 'followed': False},
        {'status_code': 302, 'to_url': 'https://outside.example.com/', 'followed': False},
        {'status_code': 302, 'to_url': 'https://web.example.org/home', 'followed': False}])
    manifest, report = result(bundle, [item])
    assert upload(writer, manifest, report).status_code == 200
    # The source domain is still linkable from retained scan history after DNS removal.
    db_session.delete(db_session.get(AssetExternalDomain, 'web.example.org')); db_session.commit()
    listing = writer.get('/api/assets/external-domains?domain=web.example.org').json()
    summary = listing['items'][0]['scans'][0]
    expected = {'https://MAIN.example.net/landing': 'main.example.net', 'https://web.example.org/home': 'web.example.org'}
    assert summary['redirect_links'] == expected
    assert summary['skip_reason'] == 'redirect_out_of_scope'
    assert summary['certificate_names_count'] == 66
    assert summary['certificate_names_truncated'] is False
    history = writer.get('/api/assets/external-domains/web.example.org/reports').json()
    assert history['redirect_links'] == expected
    assert history['items'][0]['data']['tls']['subject_alt_names'] == names
    exact = writer.get('/api/assets/external-domains?domain=MAIN.example.net.').json()
    assert exact['total'] == 1 and exact['items'][0]['name'] == 'main.example.net'
    assert writer.get('/api/assets/external-domains?domain=outside.example.com').json()['total'] == 0
    assert external_collection._redirect_links(db_session, [[{'to_url': 'javascript:alert(1)'},
        {'to_url': 'https://main.example.net:bad/'}, {'to_url': 'https://user:pass@main.example.net/'}, None]]) == {}


def test_reports_remain_visible_after_dns_removal(scope, db_session, client_as):
    bundle, writer = scope
    manifest, report = result(bundle, [site(bundle['targets'][0])])
    assert upload(writer, manifest, report).json()['missing_targets'] == 1
    db_session.delete(db_session.get(AssetExternalDomain, 'web.example.org')); db_session.commit()
    item = client_as({'assets': 'read'}).get('/api/assets/external-domains').json()['items'][0]
    assert item['dns_current'] is False and item['addresses'] == [] and len(item['scans']) == 1


def test_old_scan_does_not_replace_newer_and_history_is_preserved(scope, db_session):
    bundle, writer = scope
    target = bundle['targets'][0]
    newer = site(target); older = site(target, utcnow() - dt.timedelta(days=2))
    older['http']['status_code'] = 503
    for data in (newer, older):
        manifest, report = result(bundle, [data])
        assert upload(writer, manifest, report).status_code == 200
    item = writer.get('/api/assets/external-domains').json()['items'][0]
    assert item['scans'][0]['http_status'] == 200
    assert writer.get('/api/assets/external-domains/web.example.org/reports').json()['total'] == 2


def test_scope_conflicts_are_atomic(scope, db_session):
    bundle, writer = scope
    manifest, report = result(bundle, [site(bundle['targets'][0]), site('https://outside.example.org/')])
    assert upload(writer, manifest, report).status_code == 422
    assert db_session.scalar(select(func.count()).select_from(ExternalScanImport)) == 0
    report['sites'].pop()
    assert upload(writer, manifest, report).status_code == 200
    report['sites'][0]['http']['title'] = 'edited'
    assert upload(writer, manifest, report).status_code == 422
    assert db_session.scalar(select(func.count()).select_from(ExternalScanResult)) == 1
    manifest['bundle_id'] = str(uuid.uuid4())
    assert upload(writer, manifest, report).status_code == 422


@pytest.mark.parametrize('bad', ['link', 'duplicate', 'traversal', 'extra', 'damaged', 'large', 'nul', 'url', 'time', 'status', 'schema'])
def test_untrusted_zip_rejected(scope, bad):
    bundle, _ = scope
    manifest, report = result(bundle, [site(bundle['targets'][0])])
    entries = [('manifest.json', manifest), ('reports/0001.json', report)]
    if bad == 'link':
        info = zipfile.ZipInfo('reports/0001.json'); info.create_system = 3; info.external_attr = (stat.S_IFLNK | 0o777) << 16
        entries[1] = (info, b'/etc/passwd')
    elif bad == 'duplicate': entries.append(entries[1])
    elif bad == 'traversal': entries.append(('../escape', b'data'))
    elif bad == 'extra': entries.append(('start.sh', b'echo unsafe'))
    elif bad == 'large': entries[1] = ('reports/0001.json', bytes(MAX_REPORT + 1))
    elif bad == 'nul': report['sites'][0]['http']['title'] = '\x00'
    elif bad == 'url': report['sites'][0]['final_url'] = 'javascript:alert(1)'
    elif bad == 'time': report['sites'][0]['started_at'] = '2099-01-01T00:00:00Z'
    elif bad == 'status': report['sites'][0]['http']['status_code'] = 'oops'
    elif bad == 'schema': report['schema_version'] = 'future'
    with pytest.raises(ReportError):
        parse(b'PKbroken' if bad == 'damaged' else zip_bytes(entries))


def test_no_domains_prepare_is_clear(client_as):
    response = client_as({'assets': 'write'}).post('/api/assets/external-domains/collection/prepare')
    assert response.status_code == 422


def test_downloaded_start_script_dry_run(scope, tmp_path):
    import subprocess
    _, writer = scope
    response = writer.post('/api/assets/external-domains/collection/prepare')
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        archive.extractall(tmp_path)
    # Alpine API test image has Python; the shell entry is checked separately on Bash.
    process = subprocess.run([sys.executable, str(tmp_path / 'scanner/collect_bundle.py'), '--dry-run'], capture_output=True, text=True, check=False)
    assert process.returncode == 0, process.stderr
    assert json.loads(process.stdout)['targets'] == 2


def test_detector_versions_evidence_and_conflicts_survive_import(scope):
    bundle, writer = scope
    observed = site(bundle['targets'][0])
    observed['technologies'] = [{'name': 'jQuery', 'category': 'javascript_library', 'version': '3.7.1',
        'sources': ['enthec', 'retirejs'], 'version_conflicts': ['3.6.4'], 'inferred': False,
        'evidence': [{'source': 'enthec', 'type': 'signature', 'signal': 'js:jQuery.fn.jquery', 'version': '3.7.1'}]}]
    observed['tools'] = {'enthec': {'database': {'revision': 'pinned-revision'}, 'engine': {'version': '6.10.66'}},
        'retirejs': {'engine': {'version': '6.1.0'}, 'vulnerabilities_imported': False},
        'browser': {'runtime': {'playwright': '1.65.1'}, 'blocked_resources': ['https://outside.test/chunk.js']}}
    manifest, report = result(bundle, [observed])
    response = upload(writer, manifest, report)
    assert response.status_code == 200, response.text
    history = writer.get('/api/assets/external-domains/web.example.org/reports').json()
    saved = history['items'][0]['data']
    assert saved['technologies'] == observed['technologies']
    assert saved['tools'] == observed['tools']
