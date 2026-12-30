from __future__ import annotations

import json

import httpx
import pytest

from api import collector_routes
from api.db.models import AppSetting
from api.modules.radar import scanfactory as sf
from api.platform.sync_queue import worker
from api.platform.sync_queue.models import SyncRun

BASE = '/api/radar/scanfactory'
PROJECT = 'd172d149-1031-4f59-b51b-f7bd0988a1f4'
FORM = {'url': 'https://scanner.example/api/', 'project_id': PROJECT, 'api_token': 'Bearer demo.test', 'enabled': True}


@pytest.fixture
def upstream(monkeypatch):
    hosts = {'items': [{'ipv4': '192.0.2.11'}, {'ipv4': '192.0.2.1'}, {'ipv4': '192.0.2.11'}]}
    requests = []

    def respond(request):
        requests.append(request)
        assert request.method == 'GET'
        assert request.url.host == 'scanner.example'
        assert request.headers['authorization'] == 'Bearer demo.test'
        if request.url.path == f'/api/projects/{PROJECT}':
            return httpx.Response(200, json={'name': 'Периметр', '_id': PROJECT})
        assert request.url.path == '/api/hosts/'
        assert dict(request.url.params) == {'project_id': PROJECT, 'alive': '1', 'hidden': '0', 'limit': request.url.params['limit']}
        if request.url.params['limit'] == '1':
            return httpx.Response(200, json={'items': hosts['items'][:1]})
        return httpx.Response(200, json=hosts)

    make = httpx.Client
    monkeypatch.setattr(sf.httpx, 'Client', lambda **kwargs: make(transport=httpx.MockTransport(respond), **kwargs))
    monkeypatch.setattr(collector_routes, 'spawn', lambda fn: fn())
    return hosts, requests


def run_sync(client, session, expected='done', pending=None):
    queued = client.post(BASE + '/sync')
    assert queued.status_code == 202
    for _ in range(8):
        worker.dispatch(session)
        if pending:
            pending.pop(0)()
        session.expire_all()
        run = session.get(SyncRun, queued.json()['run_id'])
        if run.status in ('done', 'failed', 'partial'):
            detail = client.get(f'/api/settings/sync-runs/{run.id}').json()
            assert run.status == expected, [step.get('message') for step in detail['steps']]
            return detail['steps'][0]['message']
    pytest.fail('Queue did not finish')


def test_contract_queue_snapshot_and_exact_match(auth_client, db_session, upstream):
    page, calls = upstream
    saved = auth_client.put(BASE + '/settings', json=FORM)
    assert saved.status_code == 200 and saved.json()['api_token_set']
    assert 'demo.test' not in saved.text
    stored = json.loads(db_session.get(AppSetting, sf.CONFIG).value_json)
    assert stored['token_encrypted'].startswith('enc:v1:')
    assert auth_client.post(BASE + '/test').json() == {'project': 'Периметр'}
    assert auth_client.get(BASE + '/hosts').json()['imported_at'] is None
    run_sync(auth_client, db_session)
    initial = auth_client.get(BASE + '/hosts').json()
    assert initial['items'] == ['192.0.2.1', '192.0.2.11'] and initial['complete']
    assert auth_client.get(BASE + '/hosts?q=192.0.2.1&limit=1&offset=1').json()['exact_match']
    assert not auth_client.get(BASE + '/hosts?q=192.0.2').json()['exact_match']
    assert len(calls) == 4
    tasks = auth_client.get('/api/settings/schedules').json()['items']
    assert any(t['module'] == 'radar' and t['kind'] == 'scanfactory_sync' for t in tasks)
    page['items'] = [{'ipv4': 'broken'}]
    assert 'IPv4' in run_sync(auth_client, db_session, 'failed')
    assert auth_client.get(BASE + '/hosts').json() == initial
    page.update(items=[{'ipv4': '192.0.2.9'}], total=3100)
    run_sync(auth_client, db_session, 'partial')
    assert auth_client.get(BASE + '/hosts').json()['complete'] is False
    changed = {**FORM, 'project_id': '6a305542-eb1d-403d-a977-a94ded1bd6a3'}
    assert auth_client.put(BASE + '/settings', json=changed).status_code == 200
    assert auth_client.get(BASE + '/hosts').json()['imported_at'] is None


def test_permissions_and_secrets(auth_client, client_as):
    assert auth_client.put(BASE + '/settings', json=FORM).status_code == 200
    for rights in ('write', 'read'):
        client = client_as({'radar': rights})
        assert client.get(BASE + '/hosts').status_code == 200
        assert client.get(BASE + '/settings').status_code == 403
        assert client.put(BASE + '/settings', json=FORM).status_code == 403
        assert client.post(BASE + '/test').status_code == 403
    assert client.post(BASE + '/sync').status_code == 403
    assert client_as({}).get(BASE + '/hosts').status_code == 403
    for patch in ({'url': 'http://scanner.example'}, {'url': 'https://other.example', 'api_token': ''},
                  {'project_id': 'bad'}, {'api_token': {'password': 'demo.test'}}, {'api_token': 'a\nb'}):
        result = auth_client.put(BASE + '/settings', json=FORM | patch)
        assert result.status_code == 422 and 'demo.test' not in result.text


@pytest.mark.parametrize('status', [302, 401, 403, 429, 500])
def test_http_errors_do_not_disclose_body_or_follow_redirect(status):
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(
        status, headers={'location': 'https://redirect.example'}, text='sensitive diagnostic',
    )), base_url='https://scanner.example') as client, pytest.raises(sf.ScanFactoryError) as error:
        sf._get(client, 'projects')
    assert 'sensitive' not in str(error.value)


def test_reconfiguration_during_import_rejects_old_result(auth_client, db_session, monkeypatch):
    auth_client.put(BASE + '/settings', json=FORM)
    # The worker must release DISPATCH_LOCK before a nested HTTP request can take its shared guard.
    pending = []
    monkeypatch.setattr(collector_routes, 'spawn', pending.append)

    def concurrent_change(cfg):
        changed = auth_client.put(BASE + '/settings', json={**FORM, 'enabled': False})
        assert changed.status_code == 200
        return {'project': 'Stale', 'ips': ['192.0.2.1'], 'complete': True}

    monkeypatch.setattr(sf, 'fetch', concurrent_change)
    assert 'выключено' in run_sync(auth_client, db_session, 'failed', pending)
    assert auth_client.get(BASE + '/hosts').json()['imported_at'] is None


def test_scanfactory_retains_only_explicit_transport_port_observations(auth_client, db_session, upstream):
    page, _ = upstream
    page['items'] = [
        {'ipv4': '192.0.2.1', 'ports': [
            {'port': 80, 'protocol': 'tcp', 'state': 'closed'},
            {'port': 81, 'protocol': 'tcp', 'state': 'filtered'},
            {'port': 82, 'protocol': 'tcp'},
            {'port': 83, 'state': 'open'},
            {'port': 84, 'protocol': 'udp', 'state': 'open|filtered'},
            {'port': 443, 'protocol': 'TCP', 'state': 'open', 'banner': 'not-for-storage',
             'last_seen': '2026-12-29T10:00:00Z'}]},
        {'ipv4': '192.0.2.1', 'open_ports': {'tcp': [443, -1, 0, 65536, True], 'udp': ['53']}},
        {'ipv4': '192.0.2.11', 'open_ports': [80, '443', {'port': 80, 'protocol': 6, 'open': False}]},
    ]
    auth_client.put(BASE + '/settings', json=FORM)
    run_sync(auth_client, db_session)
    saved = sf.host_snapshot(db_session)
    assert 'not-for-storage' not in json.dumps(saved)
    assert saved['port_observations'] == [
        {'ip': '192.0.2.1', 'protocol': 'tcp', 'port': 443, 'observed_at': '2026-12-29T10:00:00+00:00'},
        {'ip': '192.0.2.1', 'protocol': 'udp', 'port': 53}]
    assert auth_client.get(BASE + '/hosts').json()['open_port_count'] == 2
    page['items'] = [{'ipv4': '192.0.2.1'}]
    run_sync(auth_client, db_session)
    assert sf.host_snapshot(db_session)['port_observations'] == []
