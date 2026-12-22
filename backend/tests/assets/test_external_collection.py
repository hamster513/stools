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
    return client.post('/api/radar/external-domains/collection/import', files={'file': ('results.zip',
        zip_bytes([('manifest.json', manifest), ('reports/0001.json', report)]), 'application/zip')})


@pytest.fixture
def scope(db_session, client_as):
    now = utcnow()
    db_session.add(AssetExternalDomain(name='web.example.org', dns={'zone': 'example.org', 'records': {}, 'errors': []},
        sources=[{'hostname': 'private-origin', 'snapshot_id': 123}], checked_at=now, verified_at=now, partial=False))
    db_session.flush()
    db_session.add(AssetExternalDomainIp(domain='web.example.org', address='8.8.8.8'))
    db_session.commit()
    writer = client_as({'radar': 'write'})
    response = writer.post('/api/radar/external-domains/collection/prepare')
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
    reader = client_as({'radar': 'read'})
    assert reader.post('/api/radar/external-domains/collection/prepare').status_code == 403
    assert upload(reader, manifest, report).status_code == 403
    registry = reader.get('/api/radar/external-domains').json()
    assert registry['items'][0]['sources'][0]['hostname'] == 'private-origin'
    assert len(registry['items'][0]['http']) == 2
    assert registry['items'][0]['scan_state'] == 'complete'
    assert registry['items'][0]['issues'] == []
    now = utcnow()
    db_session.add(AssetExternalDomain(name='z.example.org', dns={}, sources=[], checked_at=now, verified_at=now))
    db_session.commit()
    queue = reader.get('/api/radar/external-domains', params={'issue': 'any', 'limit': 1}).json()
    assert queue['total'] == 1 and queue['items'][0]['name'] == 'z.example.org'
    history = reader.get('/api/radar/external-domains/web.example.org/reports').json()
    assert history['total'] == 2
    assert history['items'][0]['data']['tls']['certificate']['issuer'] == 'Example CA'
    assert history['items'][0]['data']['http']['title'] == '<script>alert(1)</script>'
    assert reader.get('/api/radar/external-domains/collection').json()['imports'][0]['filename'] == 'results.zip'
    assets = client_as({'assets': 'write'})
    inventory = assets.get('/api/assets/external-domains').json()['items'][0]
    assert set(inventory).isdisjoint({'sources', 'scans', 'http', 'technologies'})
    for suffix in ('', '/collection', '/web.example.org/reports', '/web.example.org/latest', '/export'):
        assert assets.get('/api/radar/external-domains' + suffix).status_code == 403
    assert assets.post('/api/radar/external-domains/collection/prepare').status_code == 403
    assert upload(assets, manifest, report).status_code == 403
    for suffix in ('/collection', '/web.example.org/reports'):
        assert assets.get('/api/assets/external-domains' + suffix).status_code in (403, 404)
    for action in ('prepare', 'import'):
        assert assets.post('/api/assets/external-domains/collection/' + action).status_code in (403, 404)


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
    listing = writer.get('/api/radar/external-domains?domain=web.example.org').json()
    summary = listing['items'][0]
    expected = {'https://MAIN.example.net/landing': 'main.example.net', 'https://web.example.org/home': 'web.example.org'}
    assert {r['to']: r['domain'] for r in summary['redirects'] if r['in_registry']} == expected
    assert summary['availability'] == 'redirect' and summary['scan_state'] == 'skipped'
    assert set(summary['issues']) == {'redirect_external', 'scan_skipped'}
    assert summary['tls']['san_count'] == 66
    history = writer.get('/api/radar/external-domains/web.example.org/reports').json()
    assert history['redirect_links'] == expected
    assert history['items'][0]['data']['tls']['subject_alt_names'] == names
    exact = writer.get('/api/radar/external-domains?domain=MAIN.example.net.').json()
    assert exact['total'] == 1 and exact['items'][0]['name'] == 'main.example.net'
    assert writer.get('/api/radar/external-domains?domain=outside.example.com').json()['total'] == 0
    assert external_collection._redirect_links(db_session, [[{'to_url': 'javascript:alert(1)'},
        {'to_url': 'https://main.example.net:bad/'}, {'to_url': 'https://user:pass@main.example.net/'}, None]]) == {}


def test_reports_remain_visible_after_dns_removal(scope, db_session, client_as):
    bundle, writer = scope
    manifest, report = result(bundle, [site(bundle['targets'][0])])
    assert upload(writer, manifest, report).json()['missing_targets'] == 1
    db_session.delete(db_session.get(AssetExternalDomain, 'web.example.org')); db_session.commit()
    assert client_as({'assets': 'read'}).get('/api/assets/external-domains').json()['total'] == 0
    item = client_as({'radar': 'read'}).get('/api/radar/external-domains').json()['items'][0]
    assert item['dns_current'] is False and item['addresses'] == [] and len(item['http']) == 1


def test_old_scan_does_not_replace_newer_and_history_is_preserved(scope, db_session):
    bundle, writer = scope
    target = bundle['targets'][0]
    newer = site(target); older = site(target, utcnow() - dt.timedelta(days=2))
    older['http']['status_code'] = 503
    for data in (newer, older):
        manifest, report = result(bundle, [data])
        assert upload(writer, manifest, report).status_code == 200
    item = writer.get('/api/radar/external-domains').json()['items'][0]
    assert item['http'][0]['http_status'] == 200
    assert writer.get('/api/radar/external-domains/web.example.org/reports').json()['total'] == 2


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
    response = client_as({'radar': 'write'}).post('/api/radar/external-domains/collection/prepare')
    assert response.status_code == 422


def test_downloaded_start_script_dry_run(scope, tmp_path):
    import subprocess
    _, writer = scope
    response = writer.post('/api/radar/external-domains/collection/prepare')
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
    history = writer.get('/api/radar/external-domains/web.example.org/reports').json()
    saved = history['items'][0]['data']
    assert saved['technologies'] == observed['technologies']
    assert saved['tools'] == observed['tools']


def test_radar_registry_filters_summaries_and_exports(scope, db_session):
    import csv

    bundle, writer = scope
    root = '/api/radar/external-domains'
    now = utcnow()
    db_session.add_all([AssetExternalDomain(name=name, dns={}, sources=[], checked_at=now, verified_at=now)
                        for name in ('a.example.org', 'b.example.org')])
    db_session.commit()
    https, http = bundle['targets']
    https_scan, http_scan = site(https, now - dt.timedelta(days=1)), site(http, now - dt.timedelta(days=2))
    destination = 'https://web.example.org/end'
    redirects = [{'from_url': f'https://web.example.org/{index}', 'to_url': f'https://web.example.org/{index + 1}',
                  'status_code': 301} for index in range(4)]
    redirects.append({'from_url': destination, 'to_url': 'https://outside.example.com/', 'status_code': 302})
    for observation in (https_scan, http_scan):
        observation.update(final_url=destination, tls={'not_after_utc': (now - dt.timedelta(hours=1)).isoformat(),
            'verification_status': 'failed', 'subject_alt_names': ['web.example.org', '*.example.org']})
        observation['http']['redirects'] = [*redirects, {'to_url': 'https://user@unsafe.example.org/'}, 2]
    https_scan['technologies'] = [{'name': '=2+2'}, *[{'name': f'Tech {i}'} for i in range(12)],
        {'name': 'Rare Library', 'category': 'javascript_library', 'version': '2.1', 'version_conflicts': ['1.8'],
         'evidence': [{'source': 'detector', 'signal': 'retained in history'}]}]
    http_scan['technologies'] = [{'name': 'Rare Library', 'version': '3.0', 'version_conflicts': {'nested': True}}]
    manifest, report = result(bundle, [https_scan, http_scan])
    assert upload(writer, manifest, report).status_code == 200

    first = writer.get(root, params={'limit': 1}).json()
    assert first['total'] == 3 and first['items'][0]['name'] == 'a.example.org'
    filtered = writer.get(root, params={'q': '.EXAMPLE.ORG', 'ip': '8.8.8.8', 'technology': 'rare library',
        'tls': 'expired', 'issue': 'redirect_external', 'scan_state': 'complete', 'limit': 1}).json()
    assert filtered['total'] == 1 and filtered['facets'] == first['facets']
    for query in ('8.8.', 'RARE', '3.0'):
        assert writer.get(root, params={'q': query, 'limit': 1}).json()['items'][0]['name'] == 'web.example.org'
    assert filtered['facets']['issues']['scan_missing'] == 2
    assert 'Rare Library' in filtered['facets']['technologies']
    assert writer.get(root, params={'issue': 'scan_missing', 'offset': 1, 'limit': 1}).json()['items'][0]['name'] == 'b.example.org'
    item = filtered['items'][0]
    assert item['last_scanned_at'].replace('Z', '+00:00') == https_scan['started_at']
    assert item['scan_state'] == 'complete'
    assert set(item['issues']) == {'tls_expired', 'redirect_external', 'version_conflict'}
    assert item['tls']['state'] == 'expired' and item['tls']['san_count'] == 2 and item['tls']['url'] == destination
    assert len(item['technologies']) == 14
    tech = next(tech for tech in item['technologies'] if tech['name'] == 'Rare Library')
    assert tech == {'name': 'Rare Library', 'versions': ['1.8', '2.1', '3.0'], 'category': 'javascript_library',
                    'conflict': True, 'targets': [http, https], 'destinations': [destination]}
    assert len(item['redirects']) == 5
    assert item['redirects'][-1] == {'from': destination, 'to': 'https://outside.example.com/', 'status_code': 302,
        'in_registry': False, 'domain': 'outside.example.com', 'targets': [http, https]}
    assert all(value['in_registry'] for value in item['redirects'][:-1])
    assert all(observation['final_url'] == destination for observation in item['http'])
    assert 'evidence' not in tech and 'data' not in item['http'][0]
    for sort in ('tls_expiry', 'last_scan'):
        for direction in ('asc', 'desc'):
            page = writer.get(root, params={'sort': sort, 'direction': direction}).json()
            assert [r['name'] for r in page['items']] == ['web.example.org', 'a.example.org', 'b.example.org']
    csv_response = writer.get(root + '/export', params={'format': 'csv', 'q': '3.0', 'issue': 'any'})
    assert csv_response.status_code == 200
    _, exported = list(csv.reader(io.StringIO(csv_response.content.decode('utf-8-sig')), delimiter=';'))
    assert exported[0] == 'web.example.org' and exported[4].startswith("'=2+2")
    xlsx = writer.get(root + '/export', params={'format': 'xlsx', 'issue': 'scan_missing'})
    assert xlsx.status_code == 200 and zipfile.is_zipfile(io.BytesIO(xlsx.content))


def test_latest_keeps_each_target_beyond_history_page(scope):
    bundle, writer = scope
    root = '/api/radar/external-domains/web.example.org'
    https, http = bundle['targets']
    now = utcnow()
    original = site(https, now - dt.timedelta(days=2))
    original['tls']['subject_alt_names'] = ['web.example.org']
    manifest, report = result(bundle, [original])
    assert upload(writer, manifest, report).status_code == 200
    for day in range(11):
        observation = site(http, now - dt.timedelta(hours=12 - day))
        manifest, report = result(bundle, [observation])
        assert upload(writer, manifest, report).status_code == 200
    history = writer.get(root + '/reports').json()
    assert history['total'] == 12 and len(history['items']) == 10
    assert {item['data']['target'] for item in history['items']} == {http}
    latest = writer.get('/api/radar/external-domains/WEB.EXAMPLE.ORG./latest').json()
    assert [item['data']['target'] for item in latest['items']] == [http, https]
    http_item, https_item = latest['items']
    assert http_item['scanned_at'].replace('Z', '+00:00') == observation['started_at']
    assert https_item['data'] == original and https_item['scanned_at'].replace('Z', '+00:00') == original['started_at']
    assert https_item['report_metadata'][0]['schema_version'] == '1.0'
    assert https_item['collection_metadata']['bundle_id'] == bundle['bundle_id']


def test_failed_and_expiring_scan_summaries(scope):
    bundle, writer = scope
    root = '/api/radar/external-domains'
    now = utcnow()
    initial = writer.get(root).json()['items'][0]
    assert (initial['scan_state'], initial['tls']['state'], initial['issues']) == ('none', 'unknown', ['scan_missing'])
    failed = site(bundle['targets'][0], now - dt.timedelta(hours=1))
    failed.update(scan_status='aborted', skip_reason='SSLCertVerificationError',
                  tls={'verification_status': 'failed', 'not_after_utc': 'bad-date', 'subject_alt_names': 'invalid'})
    manifest, report = result(bundle, [failed])
    assert upload(writer, manifest, report).status_code == 200
    item = writer.get(root, params={'scan_state': 'failed', 'tls': 'error'}).json()['items'][0]
    assert all(item['tls'][field] is None for field in ('not_after', 'san_count', 'url'))
    assert set(item['issues']) == {'tls_error', 'scan_failed'}

    observed = site(bundle['targets'][0], now)
    observed['tls'] = {'verification_status': 'verified', 'not_after_utc': (now + dt.timedelta(days=29)).isoformat()}
    manifest, report = result(bundle, [observed])
    assert upload(writer, manifest, report).status_code == 200
    item = writer.get(root, params={'scan_state': 'partial', 'tls': 'expiring'}).json()['items'][0]
    assert set(item['issues']) == {'scan_partial', 'tls_expiring'}


def test_tls_summary_only_labels_observed_certificates_and_omits_hsts_technology(scope):
    bundle, writer = scope
    root = '/api/radar/external-domains'
    https, http = bundle['targets']
    now = utcnow()
    initial = writer.get(root).json()['items'][0]['tls']
    assert all(initial[field] is None for field in ('not_after', 'san_count', 'url'))
    http_report = site(http, now)
    http_report['tls'] = None
    http_report['technologies'] = [{'name': ' HsTs ', 'category': 'security_policy', 'version': '1',
                                    'version_conflicts': ['2']}]
    unavailable = site(https, now)
    unavailable['tls'] = {'certificate_error': 'certificate_unavailable', 'subject_alt_names': []}
    unavailable['technologies'] = []
    manifest, report = result(bundle, [http_report, unavailable])
    assert upload(writer, manifest, report).status_code == 200
    data = writer.get(root).json()
    item = data['items'][0]
    assert item['tls']['state'] == 'error' and item['tls']['url'] is None and item['tls']['san_count'] is None
    assert item['technologies'] == [] and data['facets']['technologies'] == []
    assert 'version_conflict' not in item['issues']
    assert writer.get(root, params={'technology': 'HSTS'}).json()['total'] == 0
    history = writer.get(root + '/web.example.org/latest').json()['items']
    assert history[0]['data']['technologies'] == http_report['technologies']

    observed = site(https, now + dt.timedelta(seconds=1))
    observed['tls'] = {'not_after_utc': (now + dt.timedelta(days=45)).isoformat(), 'subject_alt_names': []}
    manifest, report = result(bundle, [observed])
    assert upload(writer, manifest, report).status_code == 200
    tls = writer.get(root).json()['items'][0]['tls']
    assert tls['state'] == 'valid' and tls['url'] == https and tls['san_count'] == 0


def test_nested_legacy_certificate_expiry_is_in_the_issue_queue(scope):
    bundle, writer = scope
    root = '/api/radar/external-domains'
    expires = (utcnow() - dt.timedelta(days=1)).isoformat()
    observed = site(bundle['targets'][0])
    observed['tls'] = {'not_after_utc': 'invalid old date', 'subject_alt_names': [42],
                       'certificate': {'not_after_utc': expires, 'subject_alt_names': ['web.example.org']}}
    manifest, report = result(bundle, [observed])
    assert upload(writer, manifest, report).status_code == 200
    queue = writer.get(root, params={'issue': 'tls_expired'}).json()
    assert queue['total'] == 1 and queue['facets']['issues']['tls_expired'] == 1
    tls = queue['items'][0]['tls']
    assert tls['state'] == 'expired' and tls['not_after'].replace('Z', '+00:00') == expires
    assert tls['san_count'] == 1 and tls['url'] == observed['final_url']


def test_final_domain_receives_observations_without_hiding_failed_direct_scan(scope, db_session):
    bundle, writer = scope
    root = '/api/radar/external-domains'
    now = utcnow()
    db_session.add(AssetExternalDomain(name='final.example.org', dns={}, sources=[], checked_at=now, verified_at=now))
    db_session.commit()
    with zipfile.ZipFile(io.BytesIO(writer.post(root + '/collection/prepare').content)) as z:
        bundle = json.loads(z.read('scanner/manifest.json'))
    redirected = site('https://web.example.org/', now - dt.timedelta(minutes=5))
    redirected['final_url'] = 'https://final.example.org/'
    redirected['http']['redirects'] = [{'from_url': redirected['target'], 'to_url': redirected['final_url'],
                                      'status_code': 302, 'followed': True}]
    failed = site('https://final.example.org/', now)
    failed.update(scan_status='skipped', skip_reason='total_byte_limit', technologies=[])
    manifest, report = result(bundle, [redirected, failed])
    assert upload(writer, manifest, report).status_code == 200
    summary = writer.get(root, params={'domain': 'final.example.org'}).json()['items'][0]
    assert summary['scan_state'] == 'partial'
    assert summary['technologies'][0]['name'] == 'nginx'
    assert summary['technologies'][0]['targets'] == [redirected['target']]
    assert len(summary['http']) == 1 and summary['http'][0]['skip_reason'] == 'total_byte_limit'
    assert summary['related_observations'][0]['target'] == redirected['target']
    detail = writer.get(root + '/final.example.org/latest').json()
    assert len(detail['items']) == 1 and detail['items'][0]['data']['skip_reason'] == 'total_byte_limit'
    assert len(detail['related_items']) == 1
    assert detail['related_items'][0]['data']['target'] == redirected['target']
    assert writer.get(root, params={'technology': 'nginx'}).json()['total'] == 2
    assert writer.get(root + '/final.example.org/reports').json()['total'] == 1
    # A recorded redirect destination alone is not evidence that it was visited.
    redirected.update(scan_status='skipped', skip_reason='redirect_out_of_scope',
                      final_url=redirected['target'], technologies=[])
    redirected['http']['status_code'] = 302
    redirected['started_at'] = (now + dt.timedelta(minutes=1)).isoformat()
    redirected['finished_at'] = redirected['started_at']
    manifest, report = result(bundle, [redirected])
    assert upload(writer, manifest, report).status_code == 200
    assert not writer.get(root + '/final.example.org/latest').json()['related_items']
    assert not writer.get(root, params={'domain': 'final.example.org'}).json()['items'][0]['technologies']


def test_latest_invalid_domain_is_empty_not_server_error(scope):
    _, writer = scope
    response = writer.get('/api/radar/external-domains/invalid/latest')
    assert response.status_code == 200
    assert response.json() == {'items': [], 'related_items': [], 'redirect_links': {}}


def test_page_observations_versions_and_destination_survive_import(scope, db_session):
    bundle, writer = scope
    now = utcnow(); root = '/api/radar/external-domains'
    db_session.add(AssetExternalDomain(name='final.example.org', dns={}, sources=[], checked_at=now, verified_at=now))
    db_session.commit()
    initial = site(bundle['targets'][0]); initial['technologies'] = []
    child = site('https://web.example.org/about')
    child['final_url'] = 'https://final.example.org/product'
    child['technologies'] = [{'name': 'jQuery', 'version': '1.12.4', 'versions': ['1.12.4', '3.7.1'],
        'version_conflicts': [], 'version_observations': [
            {'version': '1.12.4', 'resource': 'https://final.example.org/old.js', 'page': child['final_url'], 'kind': 'file'},
            {'version': '3.7.1', 'resource': 'https://final.example.org/new.js', 'page': child['final_url'], 'kind': 'file'}]}]
    initial['pages'] = [child]
    manifest, report = result(bundle, [initial])
    assert upload(writer, manifest, report).status_code == 200
    for name in ('web.example.org', 'final.example.org'):
        row = writer.get(root, params={'domain': name}).json()['items'][0]
        tech = row['technologies'][0]
        assert tech['versions'] == ['1.12.4', '3.7.1'] and not tech['conflict']
        assert tech['destinations'] == [child['final_url']]
    related = writer.get(root + '/final.example.org/latest').json()['related_items']
    assert len(related) == 1 and related[0]['data']['target'] == child['target']
    assert related[0]['source_target'] == initial['target']
    own = writer.get(root + '/web.example.org/latest').json()['items']
    assert len(own) == 2 and len(own[1]['data']['technologies'][0]['version_observations']) == 2
    assert writer.get(root + '/web.example.org/reports').json()['total'] == 1


@pytest.mark.parametrize('change', ['too_many', 'nested', 'invalid_url', 'foreign_origin', 'query'])
def test_invalid_page_observations_are_rejected_atomically(scope, change):
    bundle, writer = scope
    initial = site(bundle['targets'][0]); child = site('https://web.example.org/about')
    initial['pages'] = [child]
    if change == 'too_many': initial['pages'] = [child] * 5
    if change == 'nested': child['pages'] = [site('https://web.example.org/nested')]
    if change == 'invalid_url': child['final_url'] = 'javascript:alert(1)'
    if change == 'foreign_origin': child['target'] = 'https://outside.test/about'
    if change == 'query': child['target'] += '?action=remove'
    manifest, report = result(bundle, [initial])
    assert upload(writer, manifest, report).status_code == 422
    assert writer.get('/api/radar/external-domains/web.example.org/reports').json()['total'] == 0
