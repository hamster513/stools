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


def test_external_observations_are_scoped_to_the_publication(inventory, db_session, client_as):
    import json

    from api.modules.radar import scanfactory
    from api.platform.secret_fields import put_setting

    _, _, _, _, device, _ = inventory
    url = BASE + '/paths/publications'
    who = client_as({'radar': 'read'})
    pub = device.document['publications'][0]
    assert 'scanfactory' not in who.get(url, params={'overview': True}).json()['items'][0]
    device.document = {**device.document, 'publications': [
        {**pub, 'protocol': 6}, {**pub, 'ports': '80'}, {**pub, 'external': '203.0.113.50'},
        {**pub, 'external': '203.0.113.6'}, {**pub, 'protocol': 'any', 'ports': '53-80'},
        {**pub, 'protocol': 'any', 'ports': 'any'}, {**pub, 'external': '203.0.113.0/24'}]}
    saved = {'imported_at': '2026-12-21T00:00:00Z', 'complete': False, 'ips': ['203.0.113.5', '203.0.113.50'],
             'port_observations': [{'ip': '203.0.113.5', 'protocol': 'tcp', 'port': 443},
                                   {'ip': '203.0.113.5', 'protocol': 'udp', 'port': 53}]}
    put_setting(db_session, scanfactory.SNAPSHOT, json.dumps(saved), None)
    db_session.commit()
    assert client_as({}).get(url, params={'overview': True}).status_code == 403
    assert 'scanfactory' not in who.get(url).json()['items'][0]
    numeric = who.get(url, params={'q': 'tcp/443', 'overview': True, 'protocol_filter': 'tcp'}).json()
    assert any(item['publication_index'] == 0 for item in numeric['items'])
    for mode in ('internal', 'server', None):
        result = who.get(url, params={'overview': True, **({'group_by': mode} if mode else {})}).json()
        rows = result['groups'][0]['mappings'] if mode else result['items']
        observations = {(row['publication']['external'], row['publication']['ports']): row['scanfactory']
                        for row in rows}
        assert observations['203.0.113.5', '443']['ports'] == [{'protocol': 'tcp', 'port': 443}]
        assert observations['203.0.113.5', '80']['status'] == 'no_match'
        assert observations['203.0.113.50', '443']['status'] == 'ip_only'
        assert observations['203.0.113.6', '443']['status'] == 'absent'
        assert observations['203.0.113.5', '53-80']['ports'] == [{'protocol': 'udp', 'port': 53}]
        assert len(observations['203.0.113.5', 'any']['ports']) == 2
        assert observations['203.0.113.0/24', '443']['status'] == 'unmatched'
        assert all(not o['complete'] for o in observations.values())
