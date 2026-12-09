from api.modules.assets.models import (
    Asset,
    AssetExternalDomain,
    AssetObservation,
    LifecycleIdentity,
)
from api.modules.assets.services.os_lifecycle_catalog import apply_catalog
from api.modules.radar.parser import parse_dump
from api.modules.vm.models import VmCve, VmHost
from api.modules.vm.sbom_models import VmSbomConfirmedCve
from api.platform.services.host_risk import eol_risk_floor, host_risk_scores
from api.timeutil import utcnow
from tests.api.test_radar_paths import BASE
from tests.api.test_radar_paths import (
    inventory as inventory,  # noqa: PLC0414 -- register the shared pytest fixture
)


def load_eol(db):
    url = 'https://www.debian.org/releases/'
    catalog = {'schema_version': 1, 'generated_at': '2025-03-01T00:00:00Z', 'sources': [
        {'id': 'debian', 'source_url': url, 'records': [
            {'product': 'debian', 'cycle': '6', 'standard_until': '2014-05-01', 'extended_until': None,
             'extension': 'none', 'state': 'eol', 'source_url': url}], 'error': None}]}
    assert apply_catalog(db, catalog)['status'] == 'applied'


def mark_old_hosts(db, *assets):
    db.flush()
    db.add_all([LifecycleIdentity(asset_id=a.id, product='debian', key='6') for a in assets])


def test_eol_risk_before_paging_and_filtering_and_after_upgrade(db_session, client_as, inventory):
    db = db_session
    load_eol(db)
    _, _, _, _, device, _ = inventory
    plain = Asset(name='current', ip='10.1.1.1')
    solo, clean, boosted, capped = [Asset(name=name, ip=f'10.1.1.{i}')
                                    for i, name in enumerate(('', 'no-findings', 'boosted', 'capped'), start=2)]
    rounding = Asset(name='round-half-up', ip='10.1.1.6')
    vm_host = VmHost(hostname=clean.name, ip=clean.ip)
    cve = 'CVE-2026-9234'
    db.add_all([plain, solo, clean, boosted, capped, rounding, vm_host, VmCve(cve_id=cve)])
    mark_old_hosts(db, solo, clean, boosted, capped, rounding)
    db.add(AssetObservation(asset_id=clean.id, source='vm', source_key=f'{clean.name}|{clean.ip}', seen_at=utcnow()))
    for asset, risk in [(plain, 89), (boosted, 80), (capped, 95), (rounding, 70)]:
        db.add(VmSbomConfirmedCve(asset_id=asset.id, cve_id=cve, risk=risk))
    pub = device.document['publications'][0]
    device.document = {**device.document, 'publications': [{**pub, 'internal': asset.ip}
                                                            for asset in (plain, solo, clean, boosted, capped)]}
    db.commit()
    path = BASE + '/paths/publications'
    full = client_as({'radar': 'read', 'assets': 'read', 'vm': 'read'})
    client = full

    def publications(**params):
        response = client.get(path, params=params)
        assert response.status_code == 200, response.text
        return response.json()

    def risk(asset):
        response = client.post('/api/search', json={'query': asset.name or asset.ip, 'entity_id': f'host:{asset.id}'})
        assert response.status_code == 200, response.text
        return response.json()['dossier']['entity']['risk']

    assert eol_risk_floor(db) == 85
    for sort in ('external', 'server', 'severity'):
        rows = publications(sort=sort, overview=True)['items']
        hosts = {h['id']: h for row in rows for h in row['servers']}
        assert [(hosts[a.id]['host_score'], hosts[a.id]['host_level']) for a in (solo, clean, boosted, capped, plain)] == [
            (85, 'critical'), (85, 'critical'), (92, 'critical'), (100, 'critical'), (89, 'critical')]
        assert 'os_eol' not in hosts[plain.id] and all(hosts[a.id]['os_eol'] for a in (solo, clean, boosted, capped))
        assert (hosts[boosted.id]['vm_score'], hosts[boosted.id]['vm_high'], hosts[boosted.id]['vm_critical']) == (80, 1, 0)
        assert (hosts[clean.id]['vm_score'], hosts[clean.id]['vm_high'], hosts[clean.id]['vm_critical']) == (None, 0, 0)
        assert not any(key.startswith('vm_') for key in hosts[solo.id])
    assert [r['servers'][0]['id'] for r in publications(sort='severity', direction='desc', offset=1, limit=2)['items']] == [boosted.id, plain.id]
    for grouping in ('internal', 'server'):
        params = {'overview': True, 'group_by': grouping, 'sort': 'severity', 'direction': 'desc'}
        critical = publications(**params, severity_filter='critical')
        assert [g['servers'][0]['id'] for g in critical['groups'][:3]] == [capped.id, boosted.id, plain.id]
        assert all(publications(**params, severity_filter=level)['total'] == 0 for level in ('clean', 'unknown', 'high'))
    assert risk(solo)['source'] == 'Assets' and risk(solo)['level'] == 'critical'
    assert 'EoL' in risk(boosted)['reason'] and '92' in risk(boosted)['reason']
    finding = client.get('/api/vm/vulns', params={'asset_id': boosted.id}).json()['items'][0]
    assert (finding['risk'], finding['level']) == (80, 'high')
    # A caller using a different active Critical threshold gets its own floor.
    assert db.execute(host_risk_scores({solo.id}, 94, include_vm=True)).one().score == 94
    assert db.execute(host_risk_scores({rounding.id}, 60, include_vm=True)).one().score == 81

    client = client_as({'assets': 'read', 'radar': 'read'})
    restricted = publications(overview=True, group_by='server', severity_filter='critical', sort='severity')
    visible = [h for group in restricted['groups'] for h in group['servers']]
    assert {h['id'] for h in visible} == {solo.id, clean.id, boosted.id, capped.id}
    assert all(h['host_score'] == 85 and h['os_eol'] and not any(k.startswith('vm_') for k in h) for h in visible)
    assert risk(boosted) == {'source': 'Assets', 'state': 'open', 'level': 'critical',
                             'reason': 'EoL · поддержка ОС завершена · риск ≥ 85'}
    assert risk(plain) is None
    client = client_as({'vm': 'read', 'radar': 'read'})
    assert all(not row['servers'] for row in publications(sort='severity')['items'])
    assert client.post('/api/search', json={'query': capped.name, 'entity_id': f'host:{capped.id}'}).status_code == 403

    db.get(LifecycleIdentity, boosted.id).key = '12'
    db.commit()
    client = full
    restored = publications(overview=True, group_by='server', sort='severity', severity_filter='high')['groups']
    assert len(restored) == 1
    host = restored[0]['servers'][0]
    assert host['id'] == boosted.id and host['host_score'] == 80 and 'os_eol' not in host
    assert risk(boosted)['source'] == 'VM' and risk(boosted)['level'] == 'high'


def test_eol_exact_and_ambiguous_destinations_and_graph(db_session, client_as, inventory):
    db = db_session
    load_eol(db)
    _, edge, _, _, _, _ = inventory
    edge.document = parse_dump('edge.example.conf', """
        http { server { listen 10.0.0.5:443 ssl; server_name shop.example;
          location /app { proxy_pass http://unique.example:9000; }
          location /vip { proxy_pass http://10.2.2.2:9000; }
        } }
    """)
    unique = Asset(name='unique.example', ip='10.2.2.1')
    shared = Asset(name='shared.example', ip='10.2.2.2')
    # Even an asset without a hostname prevents this address from identifying a single owner.
    unnamed = Asset(ip=shared.ip)
    now = utcnow()
    db.add_all([unique, shared, unnamed, AssetExternalDomain(name='shop.example', checked_at=now, verified_at=now,
               dns={}, sources=[{'hostname': 'edge.example', 'snapshot_id': edge.id}])])
    mark_old_hosts(db, unique, shared)
    db.commit()
    client = client_as({'radar': 'read', 'assets': 'read'})
    domain_url = BASE + '/domains/shop.example/applications'
    routes = {r['address']: r for r in client.get(domain_url).json()['paths']}
    exact = routes[unique.name]['asset']
    assert exact['os_eol'] and exact['host_score'] == 85 and 'vm_score' not in exact
    assert routes[shared.ip]['asset_ambiguous'] and routes[shared.ip]['asset'] is None
    overview = client.get(BASE + '/paths/publications', params={'overview': True, 'group_by': 'internal'}).json()
    destinations = overview['groups'][0]['nginx_destination_hosts']
    assert any(d['server']['id'] == unique.id and d['server']['os_eol'] for d in destinations if d['server'])
    ambiguous = [d for d in destinations if d['ambiguous']]
    assert {d['server']['id'] for d in ambiguous} == {shared.id, unnamed.id}
    assert all('os_eol' not in d['server'] and 'host_score' not in d['server'] for d in ambiguous)

    graph = client.post('/api/search', json={'query': unique.name, 'entity_id': f'host:{unique.id}'}).json()['dossier']
    assert graph['entity']['risk']['level'] == 'critical'
    assert any(n['target'] and n['target']['id'] == f'host:{unique.id}' and n['target']['risk']['source'] == 'Assets'
               for n in graph['external_access']['nodes'])
    limited = client_as({'radar': 'read', 'vm': 'read'})
    response = limited.get(domain_url)
    assert response.status_code == 200
    # Radar routes remain visible; Assets identities and their OS/VM risk must not leak.
    assert all(row.get('asset') is None and not row.get('asset_ambiguous')
               for row in response.json()['paths'])
