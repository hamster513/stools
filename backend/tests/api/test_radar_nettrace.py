import copy

import pytest
from sqlalchemy import func, select

from api.modules.radar import nettrace_router as routes
from api.modules.radar import nettrace_service as service
from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    NettraceEvaluation,
    NettraceSnapshot,
    PublicationAccess,
)
from api.modules.radar.nettrace_client import NettraceError, NettraceHttpError, SnapshotChanged
from api.platform.sync_queue import worker
from api.platform.sync_queue.models import SyncRun

BASE = '/api/radar/nettrace'
DEVICE = '11111111-1111-1111-1111-111111111111'
SET = 'set-0123456789abcdef'
STAMP = '2026-11-20T10:00:00Z'
SNAP = {'id': SET, 'oldest_collected_at': STAMP, 'newest_collected_at': STAMP,
        'devices': [{'device': {'id': DEVICE, 'name': 'edge'}, 'topology_snapshot': {'id': 't1', 'collected_at': STAMP},
                     'policy_snapshot': {'id': 'p1', 'collected_at': STAMP}}]}
BODY = {'source': {'address': '198.51.100.25'}, 'destination': {'address': '203.0.113.15', 'port': 443}, 'protocol': 'tcp'}


def result(body=None):
    return {'evaluation_id': 'result-id', 'evaluated_at': STAMP, 'snapshot_set_id': SET, 'request': body or BODY,
            'verdict': 'allowed', 'complete': True, 'truncated': False, 'missing_data': [], 'reasons': [],
            'limitations': service.ALWAYS_LIMITATIONS,
            'snapshots': copy.deepcopy(SNAP['devices']),
            'paths': [{'path_id': 'path-1', 'verdict': 'allowed', 'reasons': [], 'missing_data': [],
                       'hops': [{'index': 1, 'device': {'id': DEVICE, 'name': 'edge'}, 'decision': 'permit',
                                 'packet_before': {'destination_port': 443}, 'packet_after': {'destination_port': 443},
                                 'snapshots': {'topology': {'id': 't1'}, 'policy': {'id': 'p1'}}}]}]}


class Fake:
    def __init__(self):
        self.calls = []
        self.changed = False
        self.race = False
        self.conflict_once = False
        self.firewall_http_status = None
        self.path_calls = 0
        self.snap = copy.deepcopy(SNAP)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def request(self, method, path, **kwargs):
        self.calls.append((method, path))
        if path == '/snapshot-set':
            return copy.deepcopy(self.snap)
        if path == '/path-evaluations':
            self.path_calls += 1
            if self.conflict_once and self.path_calls == 1:
                raise SnapshotChanged('changed')
            data = result({k: v for k, v in kwargs['body'].items() if k != 'snapshot_set_id'})
            if self.race:
                data['paths'][0]['hops'][0]['snapshots']['policy']['id'] = 'p2'
            return data
        return {'total': 1, 'items': []}

    def pages(self, path, **kwargs):
        self.calls.append(('pages', path))
        if path == '/devices':
            return [{'id': DEVICE, 'name': 'edge', 'platform': 'asa'}], {'total': 1}
        assert kwargs['snapshot_set_id'] == self.snap['id']
        if '/firewall-' in path:
            if self.firewall_http_status:
                raise NettraceHttpError(self.firewall_http_status, 'test')
            return [], {'snapshot_set_id': self.snap['id'], 'device': {'id': DEVICE}, 'snapshot': {'id': 'p1'},
                        'policy_source': {'id': DEVICE}, 'status': 'unsupported_platform',
                        'complete': False, 'incomplete_reasons': ['unsupported_platform'], 'policies': []}
        if path.endswith('/interfaces'):
            return [{'name': 'outside', 'ip': '203.0.113.1', 'network': '203.0.113.0/24'}], {'snapshot': {'id': 't1'}}
        return [], {'snapshot': {'id': 'p2' if self.changed else 'p1'}, 'status': 'ok'}


@pytest.fixture
def fake(monkeypatch):
    client = Fake()
    monkeypatch.setattr(service, 'make_client', lambda *args: client)
    monkeypatch.setattr(routes, 'make_client', lambda *args: client)
    from api import collector_routes
    monkeypatch.setattr(collector_routes, 'spawn', lambda fn: fn())
    return client


def configure(client):
    response = client.put(BASE + '/settings', json={'url': 'https://nettrace.example', 'api_token': 'ntk_test_SECRET', 'enabled': True})
    assert response.status_code == 200, response.text
    return response.json()


def drain(db, run_id):
    for _ in range(8):
        worker.dispatch(db)
        db.expire_all()
        run = db.get(SyncRun, run_id)
        if run.status in ('done', 'failed', 'cancelled', 'partial'):
            return run
    raise AssertionError('Queue did not finish')


def test_settings_encryption_permissions_and_no_secret_echo(auth_client, client_as, db_session):
    cfg = configure(auth_client)
    assert cfg['api_token_set'] and 'SECRET' not in str(cfg)
    assert db_session.get(NettraceConfig, 1).token_encrypted.startswith('enc:v1:')
    for levels in ({}, {'radar': 'read'}, {'radar': 'write'}):
        client = client_as(levels)
        assert client.get(BASE + '/settings').status_code == 403
        assert client.put(BASE + '/settings', json={'enabled': False}).status_code == 403
        assert client.post(BASE + '/test').status_code == 403
    assert auth_client.put(BASE + '/settings', json={'url': 'https://other.example', 'enabled': True}).status_code == 422
    assert auth_client.put(BASE + '/settings', json={'url': 'http://nettrace.example', 'enabled': True}).status_code == 422


def test_sync_uses_common_queue_atomic_inventory_and_schedule(auth_client, db_session, fake):
    configure(auth_client)
    queued = auth_client.post(BASE + '/sync')
    assert queued.status_code == 202
    assert auth_client.get(BASE + '/inventory').json()['total'] == 0
    run = drain(db_session, queued.json()['run_id'])
    assert run.status == 'done'
    inventory = auth_client.get(BASE + '/inventory').json()
    assert inventory['total'] == 1 and inventory['items'][0]['name'] == 'edge'
    assert auth_client.get(BASE + '/devices/' + str(inventory['items'][0]['id'])).status_code == 200
    assert any(t['module'] == 'radar' for t in auth_client.get('/api/settings/schedules').json()['items'])
    second = auth_client.post(BASE + '/sync').json()
    assert drain(db_session, second['run_id']).status == 'done'
    assert db_session.scalar(select(func.count()).select_from(NettraceSnapshot)) == 1
    fake.snap['id'] = 'set-1123456789abcdef'
    fake.changed = True
    bad = auth_client.post(BASE + '/sync').json()
    assert drain(db_session, bad['run_id']).status == 'failed'
    assert auth_client.get(BASE + '/inventory').json()['snapshot']['snapshot_set_id'] == SET
    assert db_session.scalar(select(func.count()).select_from(NettraceDevice)) == 1


def test_evaluation_queue_cache_and_snapshot_race(auth_client, db_session, fake):
    configure(auth_client)
    first = auth_client.post(BASE + '/evaluations', json=BODY)
    assert first.status_code == 202
    assert drain(db_session, first.json()['run_id']).status == 'done'
    detail = auth_client.get(BASE + '/evaluations/' + str(first.json()['id'])).json()
    assert detail['verdict'] == 'allowed' and detail['consistent'] and detail['warnings']
    second = auth_client.post(BASE + '/evaluations', json=BODY).json()
    assert drain(db_session, second['run_id']).status == 'done'
    assert fake.path_calls == 1
    assert auth_client.get(BASE + '/evaluations/' + str(second['id'])).json()['cached_from'] == first.json()['id']
    fake.race = True
    third = auth_client.post(BASE + '/evaluations', json={**BODY, 'protocol': 'udp'}).json()
    assert drain(db_session, third['run_id']).status == 'done'
    detail = auth_client.get(BASE + '/evaluations/' + str(third['id'])).json()
    assert detail['verdict'] == 'unknown' and not detail['consistent']
    assert fake.path_calls == 3


def test_conflict_retries_and_config_change_invalidates_queued(auth_client, db_session, fake):
    configure(auth_client)
    fake.conflict_once = True
    item = auth_client.post(BASE + '/evaluations', json=BODY).json()
    assert drain(db_session, item['run_id']).status == 'done'
    assert fake.path_calls == 2
    queued = auth_client.post(BASE + '/evaluations', json=BODY).json()
    configure(auth_client)  # token rotation increments generation
    assert drain(db_session, queued['run_id']).status == 'failed'
    assert fake.path_calls == 2
    record = db_session.get(NettraceEvaluation, queued['id'])
    assert record.response is None


def test_readers_cannot_run_and_inputs_are_strict(auth_client, client_as, fake):
    configure(auth_client)
    reader = client_as({'radar': 'read'})
    assert reader.get(BASE + '/inventory').status_code == 200
    assert reader.post(BASE + '/sync').status_code == 403
    assert reader.post(BASE + '/evaluations', json=BODY).status_code == 403
    assert auth_client.post(BASE + '/evaluations', json={**BODY, 'source': {'address': '::1'}}).status_code == 422
    assert auth_client.post(BASE + '/evaluations', json={**BODY, 'source': {'address': '198.51.100.25', 'port': 1}}).status_code == 422


def test_cancel_queued_calculation_and_cache_expires(auth_client, db_session, fake):
    import datetime as dt
    configure(auth_client)
    queued = auth_client.post(BASE + '/evaluations', json=BODY).json()
    assert auth_client.post(f"/api/settings/sync-runs/{queued['run_id']}/cancel").status_code == 200
    assert drain(db_session, queued['run_id']).status == 'cancelled'
    assert fake.path_calls == 0
    first = auth_client.post(BASE + '/evaluations', json=BODY).json()
    assert drain(db_session, first['run_id']).status == 'done'
    record = db_session.get(NettraceEvaluation, first['id'])
    record.finished_at = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=16)
    db_session.commit()
    next_item = auth_client.post(BASE + '/evaluations', json=BODY).json()
    assert drain(db_session, next_item['run_id']).status == 'done'
    assert fake.path_calls == 2


def test_pacing_is_persistent_and_cancellable(auth_client, db_session, monkeypatch):
    from api.jobs import JobCancelled
    configure(auth_client)
    waits = []
    monkeypatch.setattr(service, '_wait', lambda seconds, handle: waits.append(seconds))
    cfg = db_session.get(NettraceConfig, 1)
    service.paced(db_session, cfg.generation, True, None)
    service.paced(db_session, cfg.generation, True, None)
    assert len(waits) == 2 and 1.5 < waits[1] <= 2.1
    class Cancelled:
        def cancelled(self):
            return True
    with pytest.raises(JobCancelled):
        service.paced(db_session, cfg.generation, False, Cancelled())


@pytest.mark.parametrize('change', ['empty_paths', 'empty_hops', 'wrong_request'])
def test_malformed_result_cannot_confirm_access(change):
    from api.modules.radar.nettrace_client import NettraceError
    response = result()
    if change == 'empty_paths':
        response['paths'] = []
    elif change == 'empty_hops':
        response['paths'][0]['hops'] = []
    else:
        response['request'] = {**BODY, 'protocol': 'udp'}
    with pytest.raises(NettraceError):
        service.assess(SNAP, SNAP, response, BODY)


def test_missing_snapshot_and_incomplete_result_fail_closed():
    response = result()
    response['snapshots'] = []
    verdict, consistent, warnings = service.assess(SNAP, SNAP, response, BODY)
    assert verdict == 'unknown' and not consistent and warnings
    response = result()
    response['truncated'] = True
    assert service.assess(SNAP, SNAP, response, BODY)[0] == 'conditional'
    response['verdict'] = 'blocked'
    assert service.assess(SNAP, SNAP, response, BODY)[0] == 'unknown'


def test_real_client_contract_feeds_atomic_sync(auth_client, db_session, monkeypatch):
    import httpx

    from api.modules.radar.nettrace_client import NettraceClient
    configure(auth_client)
    requested = []
    wildcard = {'any': True, 'negated': False, 'items': []}
    original = {'resolved': True, 'truncated': False, 'value': 'Original', 'addresses': []}
    def handler(req):
        requested.append(req.url.path)
        assert req.headers['authorization'] == 'Bearer ntk_fixture'
        suffix = req.url.path.removeprefix('/api/ext/v1')
        if suffix == '/snapshot-set':
            data = SNAP
        elif suffix == '/devices':
            data = {'total': 1, 'items': [{'id': DEVICE, 'name': 'edge'}]}
        elif '/firewall-' in suffix:
            assert req.url.params['snapshot_set_id'] == SET
            data = {'snapshot_set_id': SET, 'device': SNAP['devices'][0]['device'], 'snapshot': {'id': 'p1'},
                    'policy_source': {'id': DEVICE}, 'status': 'ok', 'complete': True, 'incomplete_reasons': [],
                    'policies': [], 'total': 0, 'items': []}
            if suffix.endswith('/firewall-rules'):
                data.update(policies=[{'id': 'layer', 'name': 'L', 'position': 1, 'kind': 'ordered',
                                       'default_action': 'deny', 'default_action_source': 'platform_default'}],
                            total=1, items=[{'rule_id': 'rule', 'policy_id': 'layer', 'parent_rule_id': None,
                                             'position': 1, 'action': 'allow', 'enabled': True, 'complete': True,
                                             'source': wildcard, 'destination': wildcard, 'service': wildcard}])
        elif suffix.endswith('/interfaces'):
            data = {'snapshot': {'id': 't1'}, 'total': 1, 'items': [{'name': 'outside', 'zone_class': 'internet'}]}
        elif suffix.endswith('/nat-rules'):
            data = {'snapshot': {'id': 'p1'}, 'total': 1, 'items': [{'id': 'nat1', 'service': 'Original',
                    'source': {'original': {**original, 'value': 'Any'}, 'translated': original},
                    'destination': {'original': {**original, 'value': 'pub', 'addresses': ['203.0.113.15']},
                                    'translated': {**original, 'value': 'app', 'addresses': ['10.0.0.5']}}}]}
        elif suffix.endswith('/nat-publications'):
            data = {'snapshot': {'id': 'p1'}, 'status': 'ok', 'total': 1, 'items': [
                {'external': '203.0.113.15', 'internal': '10.0.0.5', 'protocol': 'tcp', 'ports': '443',
                 'kind': 'static', 'ingress_interface': None, 'nat_rule_id': 'nat1'}]}
        else:
            pytest.fail(f'Unexpected request: {suffix}')
        return httpx.Response(200, json=data)
    monkeypatch.setattr(service, 'make_client', lambda *args: NettraceClient('https://nettrace.example', 'ntk_fixture', transport=httpx.MockTransport(handler)))
    outcome = service.synchronize(db_session)
    assert outcome['devices'] == 1
    assert len(requested) == 8
    assert auth_client.get(BASE + '/inventory').json()['items'][0]['interfaces_count'] == 1
    page = auth_client.get('/api/radar/paths/publications', params={'overview': True, 'firewall_access': 'all'}).json()
    item, = page['items']
    access = item['firewall_access']
    assert access['status'] == 'all' and access['ingress_status'] == 'unknown'
    assert not access['interfaces'] and access['segments'][0]['rule_ids'] == ['rule']
    rule, = auth_client.get(BASE + f"/devices/{item['device_row_id']}/firewall-rules").json()['items']
    assert rule['rule_id'] == 'rule'
    url = BASE + f"/publications/{item['device_row_id']}/0/internet"
    detail = auth_client.get(url).json()
    assert detail['firewall_access'] == access and detail['interfaces'] == {'outside': 'internet'}
    assert not detail['recent']
    flows = auth_client.get('/api/radar/paths/publications', params={'with_checks': True}).json()
    assert flows['items'][0]['firewall_access'] == access and 'latest_check' not in flows['items'][0]

    # A previous release stopped before evaluating this publication. Same snapshot, no re-download.
    saved = db_session.get(PublicationAccess, (item['device_row_id'], 0))
    saved.status = 'unknown'
    saved.data = {'status': 'unknown', 'interfaces': [], 'segments': [], 'reason': 'В NAT не указан вход.'}
    db_session.commit()
    assert 'синхронизацию NetTrace' in auth_client.get(url).json()['firewall_access']['reason']
    requested.clear()
    refreshed = service.synchronize(db_session)
    assert refreshed['snapshot_id'] == outcome['snapshot_id'] and not refreshed['unchanged']
    assert auth_client.get(url).json()['firewall_access'] == access
    grouped = auth_client.get('/api/radar/paths/publications', params={
        'overview': True, 'group_by': 'internal', 'firewall_access': 'all'}).json()
    assert grouped['groups'][0]['mappings'][0]['sources'][0]['firewall_access'] == access
    assert service.synchronize(db_session)['unchanged']
    assert len(requested) == 2 and all(path.endswith('/snapshot-set') for path in requested)

    # A previous algorithm already stored ingress. A failed refresh must roll back even after the writes.
    saved.data = {**access, 'analysis_version': 1, 'status': 'unknown', 'segments': []}
    saved.status = 'unknown'
    db_session.commit()
    requested.clear()
    with monkeypatch.context() as patch:
        save = service.save_assessments

        def fail_after_write(*args):
            save(*args)
            raise RuntimeError('simulated failure')

        patch.setattr(service, 'save_assessments', fail_after_write)
        with pytest.raises(RuntimeError, match='simulated failure'):
            service.synchronize(db_session)
    assert auth_client.get(url).json()['firewall_access']['analysis_version'] == 1
    assert not service.synchronize(db_session)['unchanged']
    assert auth_client.get(url).json()['firewall_access'] == access
    assert access['analysis_version'] > 1 and service.synchronize(db_session)['unchanged']
    assert len(requested) == 3 and all(path.endswith('/snapshot-set') for path in requested)


@pytest.mark.parametrize('missing', [403, 404])
def test_firewall_upgrade_enriches_existing_device_without_nat_reload(auth_client, db_session, fake, missing):
    configure(auth_client)
    fake.firewall_http_status = missing
    first = service.synchronize(db_session)
    device = db_session.scalar(select(NettraceDevice).limit(1))
    device_id = device.id
    assert device.document['firewall']['status'] == ('no_scope' if missing == 403 else 'unavailable')
    fake.calls.clear()
    again = service.synchronize(db_session)
    assert again['unchanged'] and again['snapshot_id'] == first['snapshot_id']
    assert not any('nat-' in path for _, path in fake.calls)

    # Losing a prior connection after the scope is granted must keep the old snapshot.
    fake.firewall_http_status = 500
    with pytest.raises(NettraceError):
        service.synchronize(db_session)
    assert db_session.get(NettraceConfig, 1).latest_snapshot_id == first['snapshot_id']

    fake.firewall_http_status = None
    enriched = service.synchronize(db_session)
    assert not enriched['unchanged'] and enriched['snapshot_id'] == first['snapshot_id']
    assert db_session.get(NettraceDevice, device_id).document['firewall']['status'] == 'unsupported_platform'
    assert db_session.scalar(select(func.count()).select_from(NettraceSnapshot)) == 1
    fake.calls.clear()
    assert service.synchronize(db_session)['unchanged']
    assert not any('/firewall-' in path for _, path in fake.calls)


def test_legacy_device_without_firewall_document_backfills_in_place(auth_client, db_session, fake):
    configure(auth_client)
    first = service.synchronize(db_session)
    device = db_session.scalar(select(NettraceDevice).limit(1))
    device.document = {k: v for k, v in device.document.items() if k != 'firewall'}
    db_session.commit()
    enriched = service.synchronize(db_session)
    assert not enriched['unchanged'] and enriched['snapshot_id'] == first['snapshot_id']
    assert device.document['firewall']['status'] == 'unsupported_platform'


def test_radar_schedule_uses_radar_rights(client_as):
    from api.rbac import needed
    url = '/api/settings/schedules/radar/nettrace_sync/0'
    assert needed('PUT', url) == ('radar', 'admin')
    assert needed('PUT', url + '/dependencies') is None
    reader = client_as({'radar': 'read'})
    assert reader.put(url, json={}).status_code == 403
    admin = client_as({'radar': 'admin'})
    response = admin.put(url, json={'enabled': False, 'interval_hours': 24})
    assert response.status_code == 200, response.text


def test_unknown_nat_port_or_mixed_paths_cannot_confirm_access():
    response = result()
    response['paths'][0]['hops'][0]['packet_after']['destination_port'] = None
    assert service.assess(SNAP, SNAP, response, BODY)[0] == 'conditional'
    response = result()
    response['paths'][0]['verdict'] = 'unknown'
    assert service.assess(SNAP, SNAP, response, BODY)[0] == 'conditional'


def test_pinned_publication_check_rejects_snapshot_change_before_evaluation(auth_client, db_session, fake):
    configure(auth_client)
    queued = auth_client.post(BASE + '/evaluations', json=BODY).json()
    record = db_session.get(NettraceEvaluation, queued['id'])
    record.snapshot_set_id = 'set-abcdef0123456789'
    db_session.commit()
    assert drain(db_session, queued['run_id']).status == 'failed'
    assert fake.path_calls == 0
