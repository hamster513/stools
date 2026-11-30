import datetime as dt

from sqlalchemy import func, select

from api.modules.assets.core.matching import Observed
from api.modules.assets.models import Asset, AssetObservation, Network
from api.modules.assets.services.assets import (
    MatchIndex,
    apply_observation,
    asset_detail,
    merge_assets,
)
from api.modules.assets.services.topology import group_view, save_group
from api.modules.assets.topology_models import HostEndpoint, HostLinkGroup

NOW = dt.datetime.now(dt.UTC)


def host(db, name, address, ips=(), source='vm'):
    a = Asset(name=name, name_key=name, fqdn=name+'.test', ip=address)
    db.add(a); db.flush()
    o = AssetObservation(asset_id=a.id, source=source, source_key=name, name=name,
                         fqdn=name+'.test' if source == 'vm' else '', ip=address, ips=list(ips), seen_at=NOW, extra={})
    db.add(o); db.flush()
    return a, o


def fixture(db):
    first, obs1 = host(db, 'node-one', '10.0.1.10', ['10.0.1.10', '10.0.2.10', '10.0.1.12'])
    second, obs2 = host(db, 'node-two', '10.0.1.11', ['10.0.1.11', '10.0.2.11'])
    virtual, _ = host(db, 'virtual-service', '10.0.1.12', source='rt')
    nat, _ = host(db, 'published-service', '192.0.2.10', source='rt')
    payload = {'name': 'service pair', 'member_ids': [first.id, second.id], 'endpoints': [
        {'kind': 'vip', 'address': '10.0.1.12'},
        {'kind': 'nat', 'address': '192.0.2.10', 'target_ip': '10.0.1.12'},
        {'kind': 'nat', 'address': '192.0.2.11', 'target_ip': '10.0.2.11', 'target_host_id': second.id},
    ]}
    return first, second, virtual, nat, obs1, obs2, payload


def test_links_owner_networks_and_source_records(db_session):
    db = db_session
    a, b, vip, nat, o1, o2, payload = fixture(db)
    db.add_all([Network(cidr='10.0.0.0/8'), Network(cidr='10.0.1.0/24'), Network(cidr='10.0.2.0/24')]); db.flush()
    saved = save_group(db, payload, 'analyst')
    group = db.get(HostLinkGroup, saved['id'])
    endpoint = next(e for e in saved['endpoints'] if e['kind'] == 'vip')
    assert endpoint['record_asset_id'] == vip.id and endpoint['ownership']['presumed_owner_id'] == a.id
    for record in (a, b, vip, nat):
        assert asset_detail(db, record.id)['host_links'][0]['id'] == group.id
    networks = asset_detail(db, b.id)['address_networks']
    assert {n['network']['cidr'] for n in networks} == {'10.0.1.0/24', '10.0.2.0/24'}
    assert next(r for r in asset_detail(db, a.id)['address_networks'] if r['ip'] == vip.ip)['role'] == 'vip'
    # A new VM import transfers the observation, never the manual relation or source record.
    o1.ips = ['10.0.1.10', '10.0.2.10']; o2.ips = [b.ip, '10.0.2.11', vip.ip]; db.flush()
    view = group_view(db, group)
    assert next(e for e in view['endpoints'] if e['kind'] == 'vip')['ownership']['presumed_owner_id'] == b.id
    o1.ips = [a.ip, vip.ip]; db.flush()
    assert group_view(db, group)['endpoints'][0]['ownership']['status'] == 'ambiguous'
    o1.gone_at = NOW; db.flush()
    assert group_view(db, group)['endpoints'][0]['ownership']['status'] == 'incomplete'
    o1.gone_at = None; o1.ips = [a.ip]; o2.ips = [b.ip]; db.flush()
    assert group_view(db, group)['endpoints'][0]['ownership']['status'] == 'not_seen'


def test_declared_vip_cannot_merge_new_hosts_on_import(db_session):
    db = db_session
    a, b, vip, nat, o1, _o2, payload = fixture(db)
    save_group(db, payload, 'analyst')
    index = MatchIndex.load(db)
    new, rule = apply_observation(db, Observed(source='vm', source_key='node-three', name='node-three',
                           fqdn='node-three.test', ip=vip.ip, ips=[vip.ip], seen_at=NOW), index=index)
    assert new.id not in (a.id, b.id, vip.id) and rule == 0
    rt, rule = apply_observation(db, Observed(source='rt', source_key=o1.source_key+'-rt', name='node-one',
                           ip=nat.ip, seen_at=NOW), index=index)
    # An RT endpoint must not become a source of the host through a coincidentally equal name.
    assert rt.id == nat.id
    same, rule = apply_observation(db, Observed(source='rt', source_key='virtual-service', name='renamed virtual', ip=vip.ip, seen_at=NOW), index=index)
    assert same.id == vip.id and rule == 1


def test_api_rights_revision_validation_and_delete_guard(db_session, client_as):
    db = db_session
    a, b, vip, _nat, _, _, payload = fixture(db)
    db.commit()
    payload['endpoints'] = [e for e in payload['endpoints'] if e['kind'] == 'vip']
    reader = client_as('auditor')
    assert reader.post('/api/assets/host-links', json=payload).status_code == 403
    client = client_as('analyst')
    response = client.post('/api/assets/host-links', json=payload)
    assert response.status_code == 200, response.text
    saved = response.json(); gid = saved['id']
    assert reader.get(f'/api/assets/assets/{vip.id}').json()['host_links'][0]['id'] == gid
    assert reader.put(f'/api/assets/host-links/{gid}', json=payload).status_code == 403
    assert reader.delete(f'/api/assets/host-links/{gid}?revision=1').status_code == 403
    assert client.post(f'/api/assets/assets/{a.id}/merge', json={'other_id': b.id}).status_code == 422
    assert client.delete(f'/api/assets/assets/{a.id}').status_code == 422
    assert client.post('/api/assets/assets/bulk-delete', json={'ids': [vip.id]}).status_code == 422
    assert client.put(f'/api/assets/host-links/{gid}', json=payload | {'revision': 0}).status_code == 422
    changed = client.put(f'/api/assets/host-links/{gid}', json=payload | {'revision': 1, 'note': 'manual'})
    assert changed.status_code == 200, changed.text
    assert changed.json()['revision'] == 2
    assert client.post('/api/assets/host-links', json=payload).status_code == 422
    for bad in ('127.0.0.1', '::1', 'oops'):
        bad_payload = payload | {'revision': 2, 'endpoints': [{'kind': 'vip', 'address': bad}]}
        assert client.put(f'/api/assets/host-links/{gid}', json=bad_payload).status_code == 422
    before = db.scalar(select(func.count()).select_from(AssetObservation))
    assert client.delete(f'/api/assets/host-links/{gid}?revision=1').status_code == 409
    assert client.delete(f'/api/assets/host-links/{gid}?revision=2').status_code == 204
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(AssetObservation)) == before
    assert db.scalar(select(func.count()).select_from(HostEndpoint)) == 0


def test_merge_duplicate_moves_manual_membership(db_session):
    db = db_session
    a, b, vip, _, _, _, payload = fixture(db)
    saved = save_group(db, payload, 'analyst')
    duplicate, _ = host(db, 'node-two-copy', '10.0.2.11', source='rt')
    merge_assets(db, duplicate.id, b.id, 'analyst')
    data = group_view(db, db.get(HostLinkGroup, saved['id']))
    assert {m['id'] for m in data['members']} == {a.id, duplicate.id}
    assert next(e for e in data['endpoints'] if e['address'] == '192.0.2.11')['target_host_id'] == duplicate.id
    assert vip.ip not in duplicate.preserved_ips


def test_manual_addresses_bind_future_rt_import_and_list_keeps_both_networks(db_session, client_as):
    db = db_session
    a, b, _, _, _, _, payload = fixture(db)
    payload['endpoints'].append({'kind': 'vip', 'address': '10.0.2.12'})
    save_group(db, payload, 'analyst')
    record, rule = apply_observation(db, Observed(source='rt', source_key='new-vip', name=a.name,
                        ip='10.0.2.12', seen_at=NOW), index=MatchIndex.load(db))
    assert record.id not in (a.id, b.id) and rule == 0
    assert db.scalar(select(HostEndpoint.record_asset_id).where(HostEndpoint.address == '10.0.2.12')) == record.id
    db.add_all([Network(cidr='10.0.1.0/24'), Network(cidr='10.0.2.0/24')]); db.commit()
    response = client_as('auditor').get('/api/assets/assets')
    assert response.status_code == 200
    rows = {r['id']: r for r in response.json()['items']}
    assert rows[record.id]['endpoint_kind'] == 'vip'
    assert rows[b.id]['linked_groups'] == ['service pair']
    assert {n['network']['cidr'] for n in rows[b.id]['address_networks']} == {'10.0.1.0/24', '10.0.2.0/24'}
