from copy import deepcopy
from uuid import UUID

import pytest
from sqlalchemy import select

from api.modules.assets.models import Asset
from api.modules.radar.models import NettraceConfig, NettraceDevice, NettraceSnapshot

URL = '/api/radar/nettrace'
PATHS = '/api/radar/paths/publications'


def node(db, snap, number, name, host):
    device_id = str(UUID(int=number))
    nat = {'id': 'rule-' + str(number), 'order': number, 'type': 'static', 'service': 'Original',
           'destination': {'original': {'value': 'outside', 'resolved': True, 'addresses': ['203.0.113.8', '203.0.113.9']},
                           'translated': {'value': 'backend', 'resolved': True, 'addresses': [host]}}}
    if number == 2:
        nat['destination']['original']['addresses'].reverse()
    pub = {'external': '203.0.113.8', 'internal': host, 'nat_rule_id': nat['id'], 'protocol': 'tcp', 'ports': '443'}
    rules, pubs = [nat], [pub]
    if number == 2:
        extra = deepcopy(nat)
        extra.update(id='secondary-only', service='ssh')
        rules.append(extra)
        pubs.append({**pub, 'ports': '22', 'nat_rule_id': extra['id']})
    row = NettraceDevice(snapshot_id=snap.id, device_id=device_id, name=name, document={
        'device': {'name': name}, 'rules': rules, 'publications': pubs, 'interfaces': [{'name': 'wan'}],
        'rules_meta': {'status': 'ok'}, 'publications_meta': {'status': 'ok'}})
    db.add(row)
    return row


@pytest.fixture
def inventory(db_session):
    db = db_session
    snap = NettraceSnapshot(generation=1, snapshot_set_id='sample', snapshot_set={}, device_count=3, warnings=[])
    db.add(snap); db.flush()
    cfg = NettraceConfig(id=1, url='https://nettrace.example', enabled=False, generation=1, latest_snapshot_id=snap.id)
    db.add(cfg)
    nodes = [node(db, snap, i, name, '10.0.0.8') for i, name in enumerate(('edge-a', 'edge-b', 'separate'), 1)]
    db.commit()
    return cfg, nodes


def test_grouped_rules_inventory_publications_and_assets(inventory, db_session, auth_client, client_as):
    cfg, nodes = inventory
    a, b, _ = nodes
    payload = {'snapshot_id': cfg.latest_snapshot_id, 'revision': 0,
               'groups': [{'name': 'My cluster', 'members': [b.device_id, a.device_id]}]}
    assert client_as({'radar': 'read'}).put(URL + '/clusters', json=payload).status_code == 403
    assert auth_client.put(URL + '/clusters', json=payload).status_code == 200
    assert auth_client.put(URL + '/clusters', json=payload).status_code == 409
    result = auth_client.get(URL + '/inventory', params={'q': b.name}).json()
    assert result['total'] == 1
    group = result['items'][0]
    assert (group['name'], group['rules_count'], group['publications_count']) == ('My cluster', 2, 2)
    assert {m['name'] for m in group['members']} == {a.name, b.name}
    doc = auth_client.get(f'{URL}/devices/{a.id}?grouped=true').json()
    assert sorted(len(r['nodes']) for r in doc['rules']) == [1, 2]
    assert len(auth_client.get(f'{URL}/devices/{a.id}').json()['rules']) == 1
    page = auth_client.get(PATHS, params={'q': b.name, 'sort': 'ports', 'limit': 1}).json()
    assert page['total'] == 2 and page['items'][0]['publication']['ports'] == '22'
    assert page['items'][0]['device_row_id'] == b.id
    next_page = auth_client.get(PATHS, params={'q': group['name'], 'sort': 'ports', 'offset': 1}).json()
    assert next_page['items'][0]['publication']['ports'] == '443'
    check = auth_client.get(f'{URL}/publications/{b.id}/1/internet').json()
    assert check['device_name'] == group['name'] and check['device_id'] == b.device_id
    assert auth_client.get(PATHS, params={'q': '443'}).json()['total'] == 2
    asset = Asset(name='backend', name_key='backend', ip='10.0.0.8')
    db_session.add(asset); db_session.commit()
    found = auth_client.get(f'/api/assets/assets/{asset.id}/nat').json()
    assert found['total'] == 3
    assert [x['device']['name'] for x in found['items']].count(group['name']) == 2
    assert auth_client.put(URL+'/clusters', json={**payload, 'revision': 1, 'groups': []}).status_code == 200
    assert auth_client.get(PATHS).json()['total'] == 4


def test_membership_survives_sync_and_rejects_overlap(inventory, db_session, auth_client):
    cfg, nodes = inventory
    a, b, c = nodes
    payload = {'snapshot_id': cfg.latest_snapshot_id, 'revision': 0,
               'groups': [{'name': 'Cluster', 'members': [a.device_id, b.device_id]}]}
    assert auth_client.put(URL+'/clusters', json={**payload, 'groups': payload['groups'] + [
        {'name': 'Another', 'members': [a.device_id, c.device_id]}]}).status_code == 422
    assert auth_client.put(URL+'/clusters', json=payload).status_code == 200
    new = NettraceSnapshot(generation=1, snapshot_set_id='new', snapshot_set={}, device_count=1, warnings=[])
    db_session.add(new); db_session.flush()
    node(db_session, new, 2, 'renamed', '10.0.0.7')
    cfg.latest_snapshot_id = new.id
    db_session.commit()
    result = auth_client.get(URL+'/inventory').json()
    assert [(r['name'], r['rules_count']) for r in result['items']] == [('Cluster', 2)]
    assert auth_client.put(URL+'/clusters', json={**payload, 'revision': 1}).status_code == 409
    assert db_session.scalar(select(NettraceDevice).where(NettraceDevice.id == b.id)).document['device']['name'] == 'edge-b'
