import copy

import pytest

from api.modules.assets.services.nettrace_nat import asset_nat, rule_view
from api.modules.assets.services.topology import save_group
from api.modules.radar.models import NettraceConfig, NettraceDevice, NettraceSnapshot
from tests.assets.test_host_topology import host


def obj(value, *ips, resolved=True, truncated=False):
    return {'value': value, 'addresses': list(ips), 'resolved': resolved, 'truncated': truncated}


def rule(source=None, destination=None, key='r1'):
    unchanged = {'original': obj('Any'), 'translated': obj('Original')}
    return {'id': key, 'order': 1, 'type': 'static', 'service': 'Original',
                'source': source or copy.deepcopy(unchanged), 'destination': destination or copy.deepcopy(unchanged)}


@pytest.mark.parametrize('side,kind', [('source', 'snat'), ('destination', 'dnat')])
def test_translation_and_exact_addresses(side, kind):
    view = rule_view(rule(**{side: {'original': obj('public', '192.0.2.1'), 'translated': obj('private', '10.0.0.1')}}), ['10.0.0.1'])
    assert view['kind'] == kind
    assert view['matches'] == [{'address': '10.0.0.1', 'side': side, 'phase': 'translated'}]
    assert rule_view(rule(), ['10.0.0.1']) is None


def test_identity_unknown_pools_ranges_and_no_name_guess():
    same = {'original': obj('H_10.0.0.1', '10.0.0.1'), 'translated': obj('H_10.0.0.1', '10.0.0.1')}
    assert rule_view(rule(source=same), ['10.0.0.1'])['kind'] == 'identity'
    for unknown in [obj('hidden', resolved=False), obj('pool', '192.0.2.1', truncated=True)]:
        assert rule_view(rule(source={'original': same['original'], 'translated': unknown}), ['10.0.0.1'])['kind'] == 'unknown'
    assert rule_view(rule(source={'original': obj('10.0.0.1', resolved=False), 'translated': obj('Original')}), ['10.0.0.1']) is None
    for network in ['10.0.0.0/24', '10.0.0.1-10.0.0.8', '2001:db8::/64']:
        addr = '2001:db8::1' if ':' in network else '10.0.0.1'
        view = rule_view(rule(source={'original': obj('network', network), 'translated': obj('pool', '192.0.2.1', '192.0.2.2')}), [addr])
        assert view['kind'] == 'snat'
        assert view['source']['translated']['addresses'] == ['192.0.2.1', '192.0.2.2']


@pytest.fixture
def nat_inventory(db_session):
    db = db_session
    a, _ = host(db, 'one', '10.0.0.1', ['10.0.0.1', '10.0.1.1'])
    b, _ = host(db, 'two', '10.0.0.2')
    public, _ = host(db, 'published-vip', '192.0.2.9', source='rt')
    save_group(db, {'name': 'pair', 'member_ids': [a.id, b.id], 'endpoints': [{'kind': 'vip', 'address': '10.0.0.9'}]}, 'analyst')
    snap = NettraceSnapshot(generation=1, snapshot_set_id='set1', snapshot_set={}, device_count=1, warnings=[])
    db.add(snap); db.flush()
    cfg = NettraceConfig(id=1, generation=1, latest_snapshot_id=snap.id, url='https://secret.test', token_encrypted='SECRET', enabled=False)
    device = NettraceDevice(snapshot_id=snap.id, device_id='dev1', name='firewall1', document={
        'rules_meta': {'snapshot': {'id': 'policy1'}, 'status': 'ok'},
        'rules': [rule(destination={'original': obj('external', public.ip), 'translated': obj('shared', '10.0.0.9')})],
        'publications': [{'nat_rule_id': 'r1', 'external': public.ip, 'internal': '10.0.0.9', 'ports': '443', 'protocol': 'tcp'}],
    })
    db.add_all([cfg, device]); db.commit()
    return a, b, public, cfg, device


def test_both_permissions_before_data_and_vip_only_write(client_as, db_session, nat_inventory):
    a, b, _, _, _ = nat_inventory
    url = f'/api/assets/assets/{a.id}/nat'
    for rights in [{'assets': 'read'}, {'radar': 'read'}, {}]:
        response = client_as(rights).get(url)
        assert response.status_code == 403
        assert 'firewall1' not in response.text and 'SECRET' not in response.text
    client = client_as({'assets': 'read', 'radar': 'read'})
    response = client.get(url)
    assert response.status_code == 200, response.text
    assert response.json()['items'][0]['kind'] == 'dnat'
    assert 'SECRET' not in response.text and 'secret.test' not in response.text
    assert client.get(url+'?limit=101').status_code == 422
    response = client_as({'assets': 'write'}).post('/api/assets/host-links', json={
        'name': 'bad manual NAT', 'member_ids': [a.id, b.id], 'endpoints': [{'kind': 'nat', 'address': '192.0.2.8', 'target_ip': a.ip, 'target_host_id': a.id}]})
    assert response.status_code == 422


def test_shared_vip_reverse_links_disabled_snapshot_and_connection_change(db_session, nat_inventory):
    a, b, public, cfg, device = nat_inventory
    for host_id in [a.id, b.id, public.id]:
        view = asset_nat(db_session, host_id)
        assert view['state'] == 'ready' and view['sync_enabled'] is False
        assert view['snapshot']['collected_at']
        assert view['total'] == 1 and view['items'][0]['device']['id'] == device.id
        assert {a.id, b.id, public.id} <= {h['id'] for h in view['items'][0]['assets']}
    assert asset_nat(db_session, a.id, offset=1)['items'] == []
    cfg.generation = 2; db_session.flush()
    assert asset_nat(db_session, a.id)['state'] == 'connection_changed'
    assert asset_nat(db_session, a.id)['items'] == []
    snap = NettraceSnapshot(generation=2, snapshot_set_id='set2', snapshot_set={}, device_count=0, warnings=[])
    db_session.add(snap); db_session.flush(); cfg.latest_snapshot_id = snap.id; db_session.flush()
    assert asset_nat(db_session, a.id)['total'] == 0


def test_secondary_ip_live_observations_and_unresolved_objects(db_session, nat_inventory):
    a, _, _, _, device = nat_inventory
    doc = copy.deepcopy(device.document)
    doc['rules'] = [rule(source={'original': obj('secondary', '10.0.1.1'), 'translated': obj('Original')})]
    device.document = doc; db_session.flush()
    view = asset_nat(db_session, a.id)
    assert view['items'][0]['kind'] == 'identity'
    assert a.id in {h['id'] for h in view['items'][0]['assets']}
    doc = copy.deepcopy(doc); doc['rules'][0]['source']['original']['resolved'] = False
    device.document = doc; db_session.flush()
    assert asset_nat(db_session, a.id)['total'] == 0
