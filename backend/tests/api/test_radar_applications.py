"""Account for public names independently from ownership and the permissions of each source."""
from copy import deepcopy

from sqlalchemy import select

from api.modules.assets.models import AssetExternalDomain
from api.modules.radar import application_service as service
from api.modules.radar import application_signals, application_threats
from api.modules.radar.models import RadarDomainObservation, RadarIssue
from api.platform.findings.models import FindingState
from api.timeutil import utcnow
from tests.api.test_change_analysis import instant, ready

URL = '/api/radar/applications'
NAME = 'customer.example.org'
APP = {'name': 'Customer', 'owner': 'Support', 'department': 'IT', 'criticality': 'critical',
       'bindings': [{'domain': NAME.upper() + '.'}]}
API = {'name': 'Service', 'bindings': [{'domain': NAME, 'path': '/api/', 'port': 443}]}
CVE = 'CVE-2025-0001'


def seed(db):
    now = utcnow()
    db.add(AssetExternalDomain(name=NAME, dns={}, sources=[], verified_at=now, checked_at=now))
    db.commit()


def success(response):
    assert response.status_code == 200, response.text[:180]
    return response.json()


def test_registration_exact_binding_revision_and_loss_of_dns(db_session, client_as):
    seed(db_session)
    assert client_as({'radar': 'read'}).post(URL, json=APP).status_code == 403
    client = client_as({'radar': 'write'})
    assert client.post(URL, json={**APP, 'bindings': [{'domain': 'unknown.example.org'}]}).status_code == 422
    assert client.post(URL, json={**APP, 'bindings': [{'domain': NAME, 'path': '/api?token=1'}]}).status_code == 422
    app = success(client.post(URL, json=APP))
    route = URL + '/' + str(app['id'])
    assert app['bindings'] == [{'domain': NAME, 'port': None, 'path': '/'}]
    assert client.post(URL, json={**APP, 'name': 'second'}).status_code == 409
    success(client.post(URL, json=API))
    db_session.delete(db_session.get(AssetExternalDomain, NAME))
    db_session.commit()
    edit = {**APP, 'revision': app['revision'], 'owner': 'New owner'}
    assert success(client.put(route, json=edit))['revision'] == 2
    assert client.put(route, json=edit).status_code == 409
    assert success(client.get(route))['app']['owner'] == 'New owner'
    assert success(client.get(URL, params={'domain': NAME}))['total'] == 2
    assert success(client.put(route, json={**edit, 'bindings': [], 'revision': 2}))['bindings'] == []
    assert success(client.get(URL, params={'domain': NAME}))['total'] == 1
    assert success(client.post(URL + '/refresh', json={}))['run_id']


def scenario(db, monkeypatch):
    seed(db)
    data = {'facts': [], 'routes': [], 'issues': [], 'history': {'dns': ['203.0.113.1']},
            'scanned_at': utcnow().isoformat(), 'scan_state': 'complete', 'scanner': 'a'}
    advisory = {'id': CVE, 'status': 'matched', 'reason': 'range', 'severity': 'medium',
                'epss': .8, 'kev': False, 'sources': ['GHSA', 'NVD'], 'aliases': [], 'fingerprint': 'f1'}
    tech = {'name': 'Library', 'version': '2.1.0', 'port': 443, 'path': '/api/v1',
            'reference_ready': True, 'status': 'matched', 'eol': None, 'findings': [advisory]}
    monkeypatch.setattr(application_signals, 'collect_signals', lambda *_: {NAME: deepcopy(data)})
    monkeypatch.setattr(application_threats, 'collect_technologies', lambda *_: {NAME: [deepcopy(tech)]})
    return data, tech, advisory


def test_summary_permissions_assignment_reconcile_and_recurrence(client_as, db_session, monkeypatch):
    data, tech, advisory = scenario(db_session, monkeypatch)
    full = {'radar': 'write', 'vm': 'read'}
    client = client_as(full)
    first, second = (success(client.post(URL, json=body))['id'] for body in (APP, API))
    service.refresh(db_session)
    assert success(client.get(f'{URL}/{first}'))['domains'][0]['technologies'] == []
    detail = success(client.get(f'{URL}/{second}'))
    assert detail['risk'] == 'high'
    issue = next(r for r in detail['issues'] if r['code'] == 'advisory')
    assert issue['apps'][0]['id'] == second
    args = {'module': 'radar', 'scope_id': issue['scope'], 'key': issue['key']}
    state = '/api/findings/state'
    assert success(client.put(state, json={**args, 'status': 'in_work'}))['status'] == 'in_work'
    assert success(client.get(URL, params={'view': 'threats'}))['items'][0]['change'] == 'baseline'
    advisory['fingerprint'] = 'f2'
    service.refresh(db_session)
    assert success(client.get(URL, params={'view': 'threats', 'filter': 'changed'}))['total'] == 1
    reader = client_as({'radar': 'write'})
    wrong = success(reader.get('/api/auth/me'))['login']
    available = success(client.get('/api/users/directory', params={'module': 'radar', 'scope_id': issue['scope']}))
    assert wrong not in {u['login'] for u in available}
    assert client.put(state, json={**args, 'assignee': wrong}).status_code == 422
    assert reader.get(state, params=args).status_code == 403
    assert reader.put(state, json={**args, 'status': 'new'}).status_code == 403
    assert reader.get(URL, params={'view': 'threats'}).status_code == 403
    assert reader.get(URL, params={'view': 'issues', 'q': CVE}).json()['total'] == 0
    assert not success(reader.get(f'{URL}/{second}'))['risk']
    assert CVE not in reader.get(f'{URL}/domain/{NAME}').text
    tech.update(status='no_match', version='3.0.0', findings=[])
    data['scan_state'] = 'partial'
    service.refresh(db_session)
    assert success(client.get(state, params=args))['status'] == 'in_work'
    assert db_session.get(RadarIssue, issue['key']).frozen
    data['scan_state'], data['scanner'] = 'complete', 'b'
    service.refresh(db_session)
    assert success(client.get(state, params=args))['status'] == 'in_work'
    data['scanner'] = 'a'
    service.refresh(db_session)
    assert success(client.get(state, params=args))['status'] == 'in_work'
    tech['outside_ids'] = [CVE]
    service.refresh(db_session)
    assert success(client.get(state, params=args))['status'] == 'resolved'
    summary = success(client.get(URL + '/summary'))
    for metric in summary['metrics']:
        if metric['view'] != 'technologies':
            params = {'view': metric['view'], 'filter': metric['filter']}
            assert metric['count'] == success(client.get(URL, params=params))['total']
    tech.update(status='matched', version='2.1.0', findings=[advisory])
    service.refresh(db_session)
    assert success(client.get(state, params=args))['status'] == 'reopened'
    assert len(list(db_session.scalars(select(FindingState).where(FindingState.module == 'radar')))) == 1


def test_ambiguous_version_never_hides_stronger_evidence(db_session, monkeypatch):
    _, tech, _ = scenario(db_session, monkeypatch)
    review = deepcopy(tech)
    review['version'] = '2.0'
    review['findings'][0]['status'] = 'review'
    for combination in ([review, tech], [tech, review]):
        monkeypatch.setattr(application_threats, 'collect_technologies', lambda *_, values=combination: {NAME: values})
        service.refresh(db_session)
        risks = [row for row in db_session.scalars(select(RadarIssue)) if row.data['code'] == 'advisory']
        assert len(risks) == 1 and risks[0].data['severity'] == 'high'


def test_comparable_dns_history_in_feed_and_links(client_as, db_session, monkeypatch):
    data, _, _ = scenario(db_session, monkeypatch)
    for n, value in enumerate((['203.0.113.2'], None, ['203.0.113.2'], ['203.0.113.3'])):
        data['history']['dns'] = value
        monkeypatch.setattr(service, 'utcnow', lambda i=n: instant(i))
        service.refresh(db_session)
    samples = list(db_session.scalars(select(RadarDomainObservation).order_by(RadarDomainObservation.id)))
    assert len(samples) == 2
    reader = client_as({'radar': 'read'})
    result = ready(reader, 0, 6, source='external_domains', domain=NAME)
    event, = result['items']
    assert event['field'] == 'Адреса DNS'
    assert event['before'] == samples[0].values
    assert event['after'] == samples[1].values
    for side in ('previous', 'current'):
        sample_id = event[side]['id']
        assert f'sample={sample_id}' in event[side]['href']
        assert success(reader.get(f'{URL}/domain/{NAME}?sample={sample_id}'))['sample']['id'] == sample_id
    assert reader.get(f'{URL}/domain/other.example.org?sample={sample_id}').status_code == 404
