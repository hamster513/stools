from api.modules.radar.firewall_store import save_firewall
from api.modules.radar.models import NettraceDevice
from tests.api import test_radar_paths as path_fixtures

BASE = path_fixtures.BASE
inventory = path_fixtures.inventory


def test_catalogue_paging_objects_and_overview_filter(inventory, db_session, client_as):
    _, _, _, _, device, _ = inventory
    pub = device.document['publications'][0]
    pubs = [{**pub, 'external': f'203.0.113.{i + 1}', 'internal': f'10.0.0.{i + 1}'} for i in range(60)]
    device.document = {**device.document, 'publications': pubs, 'firewall': {'status': 'ok'}}
    rules = [{'rule_id': str(i), 'name': f'policy-{i}', 'source': {'items': [{'kind': 'ref', 'id': 'group'}]}}
             for i in range(2501)]
    catalog = {'status': 'ok', 'policies': [{'id': 'one'}], 'rules': rules, 'objects': [
        {'id': 'group', 'members': [{'kind': 'ref', 'id': 'nested'}]},
        {'id': 'nested', 'members': [{'kind': 'ref', 'id': 'group'}]}, {'id': 'unrelated'}]}
    checks = [{'status': 'all' if i == 59 else 'blocked', 'segments': [], 'reason': 'test'} for i in range(60)]
    save_firewall(db_session, device, catalog, checks)
    db_session.commit()
    who = client_as({'radar': 'read'})
    url = BASE + f'/nettrace/devices/{device.id}/firewall-rules'
    first = who.get(url, params={'offset': 2499, 'limit': 5}).json()
    assert first['status'] == 'ok' and first['total'] == 2501
    assert [r['rule_id'] for r in first['items']] == ['2499', '2500']
    assert {o['id'] for o in first['objects']} == {'group', 'nested'}
    assert who.get(url, params={'q': 'POLICY-2500'}).json()['total'] == 1
    assert who.get(url, params={'rule_id': '12'}).json()['items'][0]['name'] == 'policy-12'
    assert client_as({}).get(url).status_code == 403
    for mode in ('internal', 'server'):
        page = who.get(BASE + '/paths/publications', params={
            'overview': 'true', 'group_by': mode, 'firewall_access': 'all', 'limit': 1}).json()
        assert page['total'] == 1 and page['groups'][0]['key'] == 'ip:10.0.0.60'
        src, = page['groups'][0]['mappings'][0]['sources']
        assert src['firewall_access']['status'] == 'all' and src['publication_index'] == 59
    detail = who.get(BASE + f'/nettrace/publications/{device.id}/59/internet').json()
    assert detail['firewall_access']['status'] == 'all'

    # A retry for this snapshot replaces existing evidence rather than adding duplicates.
    replacement = {**catalog, 'rules': rules[:1]}
    save_firewall(db_session, device, replacement, checks)
    db_session.commit()
    assert who.get(url).json()['total'] == 1


def test_legacy_snapshot_exposes_unknown_and_no_rules(inventory, client_as, db_session):
    _, _, _, _, device, _ = inventory
    device.document = {**device.document, 'interfaces': [
        {'name': 'wan', 'zone_class': 'internet', 'network': '203.0.113.0/24'}]}
    db_session.commit()
    who = client_as({'radar': 'read'})
    row, = who.get(BASE + '/paths/publications', params={'overview': 'true', 'firewall_access': 'unknown'}).json()['items']
    assert row['firewall_access']['status'] == 'unknown'
    assert row['firewall_access']['ingress_status'] == 'inferred' and row['firewall_access']['interfaces'] == ['wan']
    detail = who.get(BASE + f'/nettrace/publications/{device.id}/0/internet').json()
    assert detail['firewall_access'] == row['firewall_access']
    listing = who.get(BASE + f'/nettrace/devices/{device.id}/firewall-rules').json()
    assert listing['status'] == 'not_collected' and listing['total'] == 0


def test_cluster_members_keep_distinct_firewall_decisions(inventory, db_session, auth_client):
    _, _, _, _, first, cfg = inventory
    second = NettraceDevice(snapshot_id=first.snapshot_id, device_id='22222222-2222-2222-2222-222222222222',
                            name='second', document=first.document)
    db_session.add(second)
    db_session.flush()
    for device, status in ((first, 'blocked'), (second, 'all')):
        save_firewall(db_session, device, {}, [{'status': status, 'segments': []}])
    db_session.commit()
    assert auth_client.put(BASE + '/nettrace/clusters', json={
        'snapshot_id': cfg.latest_snapshot_id, 'revision': 0,
        'groups': [{'name': 'pair', 'members': [first.device_id, second.device_id]}]}).status_code == 200
    url = BASE + '/paths/publications'
    filtered = auth_client.get(url, params={'overview': True, 'firewall_access': 'all'}).json()
    assert filtered['total'] == 1 and filtered['items'][0]['device_row_id'] == second.id
    grouped = auth_client.get(url, params={'overview': True, 'group_by': 'internal'}).json()
    sources = grouped['groups'][0]['mappings'][0]['sources']
    assert {s['firewall_access']['status'] for s in sources} == {'blocked', 'all'}
    for device, ingress in ((first, 'unknown'), (second, 'inferred')):
        save_firewall(db_session, device, {}, [{'status': 'all', 'segments': [], 'ingress_status': ingress,
                                               'interfaces': ['wan'] if ingress == 'inferred' else []}])
    db_session.commit()
    access = auth_client.get(url, params={'with_checks': True}).json()
    assert access['total'] == 2
    assert {s['firewall_access']['ingress_status'] for s in access['items']} == {'unknown', 'inferred'}
