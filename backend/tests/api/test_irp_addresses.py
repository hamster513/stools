"""Secondary address identity and backward-compatible enrichment."""
import pytest

from api.modules.assets.models import Asset, AssetObservation
from api.modules.vm.models import VmCve, VmHost, VmHostCve, VmRefAttack
from api.timeutil import utcnow

PREFIX = '/api/integrations/irp/v1'


@pytest.fixture
def enrichment(client, monkeypatch):
    monkeypatch.setenv('STOOLS_IRP_SERVICE_TOKEN', 'address-test-token')
    monkeypatch.setenv('STOOLS_IRP_ENRICHMENT_SCOPES', 'assets,accounts,av,vm,attack,exposure')

    def call(kind, value, sources=None):
        payload = {'entities': [{'kind': kind, 'value': value}]}
        if sources is not None:
            payload['sources'] = sources
        response = client.post(f'{PREFIX}/enrichment', json=payload,
                               headers={'Authorization': 'Bearer address-test-token'})
        assert response.status_code == 200, response.text
        assert response.json()['contract_version'] == '1.0'
        return response.json()['results']
    return call


def observation(asset, key, **kwargs):
    return AssetObservation(asset_id=asset.id, source='vm', source_key=key, seen_at=utcnow(), **kwargs)


def test_observation_aliases_across_sources(db_session, enrichment):
    from api.modules.ksc.models import KscHost, KscServer, KscSnapshot
    from api.routers.irp_owners import OwnersRequest, asset_owners

    db = db_session
    host = Asset(name='canonical')
    server = KscServer(name='synthetic')
    db.add_all([host, server])
    db.flush()
    previous = Asset(name='previous', merged_into=host.id)
    snap = KscSnapshot(server_id=server.id, collected_at=utcnow(), source='file', hosts=1)
    db.add_all([previous, snap])
    db.flush()
    db.add_all([
        observation(previous, 'vm-alias|192.0.2.6', name='WEB-01', fqdn='WEB-01.example.org'),
        observation(host, 'dup', name='web-01'), observation(host, 'dead', name='gone', gone_at=utcnow()),
        AssetObservation(asset_id=previous.id, source='ksc', source_key=f'{server.id}:key', seen_at=utcnow()),
        KscHost(snapshot_id=snap.id, host_id='key', name='ksc-alias'),
    ])
    db.commit()
    for kind, value in [('host', 'web-01'), ('domain', 'Web-01.EXAMPLE.org')]:
        asset, av = enrichment(kind, value, ['assets', 'av'])
        assert asset['data']['matches'][0]['id'] == str(host.id) and asset['status'] == 'ok'
        assert av['status'] == 'ok' and av['data']['matches'][0]['name'] == 'ksc-alias'
    assert enrichment('host', 'gone', ['assets'])[0]['status'] == 'not_found'
    rows = asset_owners(db, OwnersRequest(hosts=['web-01', 'web-01.example.org']), frozenset({'owners'}))
    assert all(r.asset and r.asset['id'] == str(host.id) for r in rows.results)
    db.add(Asset(name='web-01'))
    db.commit()
    assert all(r['status'] == 'ambiguous' for r in enrichment('host', 'web-01', ['assets', 'av']))
    rows = asset_owners(db, OwnersRequest(hosts=['web-01']), frozenset({'owners'}))
    assert rows.results[0].status == 'ambiguous' and not rows.results[0].owners


def test_account_alias_before_limit_and_domain_collision(db_session, enrichment):
    from api.modules.assets.models import AssetUser

    db = db_session
    user = AssetUser(sam='current', domain='example.org')
    db.add(user)
    db.flush()
    mid = AssetUser(sam='mid', merged_into=user.id)
    db.add(mid)
    db.flush()
    db.add_all(AssetUser(sam='old', name_key=r'example.org\old', upn='old@example.org', merged_into=mid.id)
               for _ in range(24))
    db.commit()
    for value in ('OLD', 'Old@example.org', r'example.org\old'):
        row, = enrichment('user', value, ['accounts'])
        assert row['status'] == 'ok' and row['data']['matches'][0]['id'] == str(user.id)
    assert enrichment('user', 'ol', ['accounts'])[0]['status'] == 'not_found'
    db.add(AssetUser(sam='old', domain='other.example'))
    db.commit()
    assert enrichment('user', 'old', ['accounts'])[0]['status'] == 'ambiguous'


@pytest.mark.parametrize('address,stored', [('198.51.100.7', '198.51.100.7'),
                                           ('2001:db8::7', '2001:0DB8:0:0:0:0:0:7')])
def test_secondary_ip_returns_all_current_addresses(db_session, enrichment, address, stored):
    host = Asset(name='APP-07', name_key='app-07', ip='192.0.2.7', preserved_ips=['192.0.2.9'])
    db_session.add(host)
    db_session.flush()
    db_session.add_all([
        observation(host, 'app|192.0.2.7', ip='192.0.2.7', ips=[stored, 'invalid', '192.0.2.7']),
        observation(host, 'old|192.0.2.88', ip='192.0.2.88', gone_at=utcnow()),
    ])
    db_session.commit()
    result, = enrichment('ip', address, ['assets'])
    assert result['status'] == 'ok'
    match, = result['data']['matches']
    assert match['id'] == str(host.id)
    assert match['ip'] == '192.0.2.7'
    assert set(match['addresses']) == {'192.0.2.7', '192.0.2.9', address}
    missing, = enrichment('ip', '192.0.2.88', ['assets'])
    assert missing['status'] == 'not_found'


def test_preserved_ip_ignores_merged_duplicate(db_session, enrichment):
    live = Asset(name='live', name_key='live', preserved_ips=['192.0.2.77'])
    db_session.add(live)
    db_session.flush()
    db_session.add(Asset(name='merged', ip='192.0.2.77', merged_into=live.id))
    db_session.commit()
    result, = enrichment('ip', '192.0.2.77', ['assets'])
    assert result['status'] == 'ok'
    assert result['data']['matches'][0]['id'] == str(live.id)
    db_session.add(Asset(name='other', ip='192.0.2.77'))
    db_session.commit()
    result, = enrichment('ip', '192.0.2.77', ['assets'])
    assert result['status'] == 'ambiguous'
    assert len(result['data']['matches']) == 2


def test_secondary_ip_resolves_vm_and_attack_without_guessing(db_session, enrichment):
    asset = Asset(name='app', ip='192.0.2.7')
    vm = VmHost(hostname='app', ip='192.0.2.7')
    cve = VmCve(cve_id='CVE-2026-9876')
    db_session.add_all([asset, vm, cve])
    db_session.flush()
    db_session.add_all([
        observation(asset, 'app|192.0.2.7', ips=['198.51.100.7']),
        VmHostCve(host_id=vm.id, cve_id=cve.cve_id, risk=7),
        VmRefAttack(cve_id=cve.cve_id, technique_id='T1190', mapping_type='exploitation_technique'),
    ])
    db_session.commit()
    vm_result, attack = enrichment('ip', '198.51.100.7', ['vm', 'attack'])
    assert vm_result['status'] == attack['status'] == 'ok'
    assert vm_result['data']['vulnerabilities'][0]['cve_id'] == cve.cve_id
    assert attack['data']['matches'][0]['technique_id'] == 'T1190'
    # Identity remains ambiguous even when only one candidate has a VM row.
    db_session.add(Asset(name='unrelated', ip='198.51.100.7'))
    db_session.commit()
    results = enrichment('ip', '198.51.100.7', ['vm', 'attack'])
    assert [r['status'] for r in results] == ['ambiguous', 'ambiguous']


def test_package_only_vm_observation_is_not_clean_report(db_session, enrichment):
    host = Asset(name='package-only', ip='192.0.2.44')
    db_session.add_all([host, VmHost(hostname='other', ip='192.0.2.45')])
    db_session.flush()
    db_session.add(observation(host, 'package-only|192.0.2.44', ips=['198.51.100.44']))
    db_session.commit()
    result, = enrichment('ip', '198.51.100.44', ['vm'])
    assert result['status'] == 'not_found'
    assert 'vulnerabilities' not in result['data']


def test_default_sources_remain_five_even_when_exposure_allowed(enrichment):
    results = enrichment('host', 'missing')
    assert [r['source'] for r in results] == ['assets', 'accounts', 'av', 'vm', 'attack']


def test_merged_names_and_live_observations_resolve_to_canonical_host(db_session, enrichment):
    current = Asset(name='NEW-NAME', name_key='new-name', ip='192.0.2.10')
    db_session.add(current)
    db_session.flush()
    middle = Asset(name='middle', merged_into=current.id)
    db_session.add(middle)
    db_session.flush()
    old = Asset(name='OLD-NAME', name_key='old-name', fqdn='old.corp.test',
                preserved_ips=['198.51.100.99'], merged_into=middle.id)
    db_session.add(old)
    db_session.flush()
    db_session.add(observation(old, 'old|192.0.2.10', ips=['198.51.100.10']))
    db_session.commit()
    by_name, = enrichment('host', 'old-name', ['assets'])
    by_ip, = enrichment('ip', '198.51.100.10', ['assets'])
    for result in (by_name, by_ip):
        assert result['status'] == 'ok'
        match, = result['data']['matches']
        assert match['id'] == str(current.id)
        assert match['addresses'] == ['192.0.2.10', '198.51.100.10']
    missing, = enrichment('ip', '198.51.100.99', ['assets'])
    assert missing['status'] == 'not_found'


def test_registered_endpoint_address_and_record_are_not_host_identity(db_session, enrichment):
    from api.modules.assets.topology_models import HostEndpoint, HostLinkGroup, HostLinkMember
    from api.routers.irp_assets import resolve_assets

    member = Asset(name='member', name_key='member', ip='192.0.2.7', preserved_ips=['198.51.100.44'])
    record = Asset(name='endpoint', name_key='endpoint', fqdn='vip.corp.test', ip='2001:db8::44')
    group = HostLinkGroup(name='manual topology', actor='test')
    db_session.add_all([member, record, group])
    db_session.flush()
    db_session.add_all([
        observation(member, 'member|192.0.2.7', ips=['2001:0DB8:0:0:0:0:0:44', '192.0.2.9']),
        HostLinkMember(group_id=group.id, asset_id=member.id),
        HostEndpoint(group_id=group.id, kind='vip', address='2001:db8::44', record_asset_id=record.id),
        HostEndpoint(group_id=group.id, kind='nat', address='198.51.100.44', target_host_id=member.id),
    ])
    db_session.commit()

    for kind, value in [('ip', '2001:0db8::0044'), ('ip', '198.51.100.44'),
                        ('host', 'endpoint'), ('domain', 'vip.corp.test')]:
        missing, = enrichment(kind, value, ['assets'])
        assert missing['status'] == 'not_found'
    result, = enrichment('host', 'member', ['assets'])
    match, = result['data']['matches']
    assert match['addresses'] == ['192.0.2.7', '192.0.2.9']
    assert resolve_assets(db_session, 'domain', 'vip.corp.test', include_endpoints=True) == [record]
    assert resolve_assets(db_session, 'ip', '2001:db8::44', include_endpoints=True) == []


def test_merge_without_preserving_raw_ip_does_not_restore_it(db_session, enrichment):
    from api.modules.assets.services.assets import merge_assets

    live = Asset(name='live', name_key='live', ip='192.0.2.7')
    losing = Asset(name='old', name_key='old', ip='192.0.2.77')
    db_session.add_all([live, losing])
    db_session.flush()
    db_session.add(observation(live, 'live|192.0.2.7', name='live', ip='192.0.2.7'))
    db_session.flush()
    merge_assets(db_session, live.id, losing.id, 'test', preserve_ips=False)
    db_session.commit()

    result, = enrichment('host', 'old', ['assets'])
    assert result['status'] == 'ok'
    match, = result['data']['matches']
    assert match['addresses'] == ['192.0.2.7']
    missing, = enrichment('ip', '192.0.2.77', ['assets'])
    assert missing['status'] == 'not_found'


def test_corrupt_preserved_ip_projection_is_sanitized(db_session, enrichment):
    host = Asset(name='app', name_key='app', ip='192.0.2.7', preserved_ips=1)
    db_session.add(host)
    db_session.commit()

    result, = enrichment('host', 'app', ['assets'])
    assert result['status'] == 'error'
    assert result['data'] == {}
