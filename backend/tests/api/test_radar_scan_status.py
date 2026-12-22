from datetime import timedelta
from types import SimpleNamespace

from api.modules.assets.services import external_domains as inventory
from api.modules.radar.application_service import refresh
from api.modules.radar.scan_status import dns_state
from api.timeutil import utcnow
from tests.assets import test_external_collection as collection
from tests.assets.test_external_collection import result, site, upload

scope = collection.scope

ROOT = '/api/radar/external-domains'
NAME = 'web.example.org'


def test_skip_after_success_keeps_only_last_good_per_protocol(scope, db_session):
    bundle, writer = scope
    now = utcnow()
    targets = bundle['targets']
    for version, age in [('2', 2), ('1', 4)]:
        observations = [site(t, now - timedelta(days=age)) for t in targets]
        for r in observations:
            r['technologies'] = [{'name': 'OldTech', 'version': version}]
        assert upload(writer, *result(bundle, observations)).status_code == 200
    failed = [site(t, now) for t in targets]
    for r in failed:
        r.update(scan_status='skipped', skip_reason='non_200_response', technologies=[], http={'status_code': 403})
    assert upload(writer, *result(bundle, failed)).status_code == 200
    row = writer.get(ROOT, params={'dns_state': 'resolved', 'availability': 'denied', 'scan_state': 'skipped'}).json()['items'][0]
    assert not row['technologies'] and row['issues'] == ['scan_skipped']
    assert {c['code'] for c in row['checks']} == {403}
    assert {c['protocol'] for c in row['last_success']} == {'http', 'https'}
    assert all(c['technologies'] == ['OldTech 2'] for c in row['last_success'])
    assert writer.get(ROOT, params={'technology': 'OldTech'}).json()['total'] == 0
    refresh(db_session)
    app = writer.get('/api/radar/applications', params={'view': 'domains'}).json()['items'][0]
    for key in ('scan_state', 'dns_state', 'availability', 'checks', 'last_success'):
        assert app[key] == row[key]
    detail = writer.get('/api/radar/applications/domain/' + NAME).json()['domains'][0]
    assert not detail['technologies'] and detail['last_success'] == row['last_success']

    # A successful but empty observation supersedes old evidence for this scheme alone.
    clean = site(targets[0], now + timedelta(hours=1))
    clean['technologies'] = []
    assert upload(writer, *result(bundle, [clean])).status_code == 200
    updated = writer.get(ROOT).json()['items'][0]
    assert updated['scan_state'] == 'partial'
    assert [r['protocol'] for r in updated['last_success']] == ['http']


def test_dns_error_is_not_nxdomain_and_negative_evidence_survives_inventory(scope, db_session, monkeypatch):
    bundle, writer = scope
    r = site(bundle['targets'][0])
    r.update(scan_status='skipped', skip_reason='dns_error', final_url=None, technologies=[], http={}, tls=None)
    assert upload(writer, *result(bundle, [r])).status_code == 200
    before = writer.get(ROOT).json()['items'][0]
    assert (before['dns_state'], before['availability'], before['scan_state']) == ('resolved', 'unchecked', 'skipped')
    monkeypatch.setattr(inventory, 'system_resolver', lambda: None)
    monkeypatch.setattr(inventory, 'candidates', lambda db: {NAME: [], 'internal.example.org': []})
    handle = SimpleNamespace(stage=lambda *a, **kw: None, report_progress=lambda *a, **kw: None, cancelled=lambda: False)
    for code, expected in [('error', 'error'), ('nxdomain', 'nxdomain'), ('empty', 'empty')]:
        dns = {'records': {f'{q} {NAME}': {'status': code} for q in ('A', 'AAAA')}, 'errors': []}
        monkeypatch.setattr(inventory, 'lookup', lambda *args, data=dns: ([], data, False))
        assert inventory.synchronize(db_session, handle)['public'] == 0
        data = writer.get(ROOT).json()
        assert data['total'] == 1
        row = data['items'][0]
        assert row['dns_state'] == expected and row['dns_at'] and not row['addresses']
    assert dns_state(NAME, {'records': {'A ' + NAME: {'status': 'error'}}}, True) == 'error'


def test_partial_is_distinct_from_unreachable_and_redirects_do_not_relabel_success(scope, db_session):
    bundle, writer = scope
    now = utcnow()
    rows = [site(t, now) for t in bundle['targets']]
    for r in rows:
        r.update(final_url='https://other.example.org/?token=do-not-copy')
        r['http']['redirects'] = [{'status_code': 302, 'to_url': r['final_url']}]
    assert upload(writer, *result(bundle, rows)).status_code == 200
    entry = writer.get(ROOT).json()['items'][0]
    assert entry['availability'] == 'redirect' and entry['scan_state'] == 'partial'
    assert 'do-not-copy' not in str(entry['checks'])
    new = [site(t, now + timedelta(hours=1)) for t in bundle['targets']]
    new[0].update(scan_status='skipped', skip_reason='TimeoutError', http={}, final_url=None, technologies=[])
    new[1].update(scan_status='partial', errors=['adaptive_tool_error'])
    assert upload(writer, *result(bundle, new)).status_code == 200
    row = writer.get(ROOT).json()['items'][0]
    assert row['availability'] == 'mixed' and row['scan_state'] == 'partial'
    assert not row['last_success']
    assert {c['access'] for c in row['checks']} == {'timeout', 'responded'}
    assert not row['comparable']
