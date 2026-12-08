import datetime as dt
from importlib import import_module

import pytest
from fastapi import HTTPException

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.topology_models import HostEndpoint, HostLinkGroup, HostLinkMember
from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    NettraceEvaluation,
    NettraceSnapshot,
    RadarAddressBinding,
    RadarServer,
    RadarSnapshot,
)
from api.modules.radar.parser import parse_dump
from api.modules.vm.models import VmCve, VmFindingStateRef, VmHost, VmHostCve
from api.modules.vm.sbom_models import VmSbomConfirmedCve
from api.platform.findings.models import FindingState

BASE = '/api/radar'


def nginx(db, hostname, body):
    server = RadarServer(hostname=hostname)
    db.add(server)
    db.flush()
    snap = RadarSnapshot(server_id=server.id, filename=hostname+'.conf', sha256='test', original_encrypted='not-returned', document=parse_dump(hostname+'.conf', body))
    db.add(snap)
    db.flush()
    server.latest_snapshot_id = snap.id
    db.commit()
    return server, snap


@pytest.fixture
def inventory(db_session):
    db = db_session
    server, snap = nginx(db, 'edge.example', 'http { server { listen 443 ssl; server_name app.example; location / { proxy_pass http://inside.example:8080; } } }')
    internal, inner_snap = nginx(db, 'inside.example', 'http { server { listen 8080; location / { proxy_pass http://127.0.0.1:9000; } } }')
    ns = NettraceSnapshot(generation=1, snapshot_set_id='set-0123456789abcdef', snapshot_set={}, device_count=1, warnings=[])
    db.add(ns)
    db.flush()
    cfg = NettraceConfig(id=1, url='https://nt.example', token_encrypted='fixture', ca_pem='', enabled=True, generation=1, latest_snapshot_id=ns.id)
    d = NettraceDevice(snapshot_id=ns.id, device_id='11111111-1111-1111-1111-111111111111', name='external-fw', document={'publications_meta': {'status': 'ok'}, 'rules_meta': {'snapshot': {'id': 'p1'}}, 'rules': [{'id': 'r1', 'service': 'Original'}], 'publications': [{'external': '203.0.113.5', 'internal': '10.0.0.5', 'protocol': 'tcp', 'ports': '443', 'kind': 'static', 'nat_rule_id': 'r1'}]})
    db.add_all([cfg, d])
    db.commit()
    return server, snap, internal, inner_snap, d, cfg


def test_binding_permissions_nat_chain_and_local_application(auth_client, client_as, db_session, inventory):
    server, snap, _internal, inner_snap, device, _ = inventory
    url = f'{BASE}/nginx/servers/{server.id}/addresses'
    assert client_as({'radar': 'read'}).put(url, json={'addresses': ['10.0.0.5']}).status_code == 403
    response = auth_client.put(url, json={'addresses': ['10.0.0.5', '10.0.0.5']})
    assert response.json()['addresses'] == ['10.0.0.5']
    listing = auth_client.get(BASE+'/paths/publications').json()
    assert listing['total'] == 1 and listing['items'][0]['publication_index'] == 0
    assert auth_client.get(BASE+'/paths/publications?q=missing').json()['total'] == 0
    path = auth_client.get(f'{BASE}/paths/publications/{device.id}/0').json()
    assert path['candidate_total'] == 1 and path['candidates'][0]['snapshot_id'] == snap.id
    assert path['candidates'][0]['public_port'] == 443
    selected = auth_client.get(f'{BASE}/paths/nginx/{snap.id}/0?route_index=1').json()
    assert selected['targets'][0]['candidates'][0]['snapshot_id'] == inner_snap.id
    leaf = auth_client.get(f'{BASE}/paths/nginx/{inner_snap.id}/0?route_index=1').json()
    assert leaf['targets'][0]['local'] and leaf['targets'][0]['port'] == 9000
    assert leaf['targets'][0]['candidates'] == []
    assert 'not-returned' not in str(path) + str(selected)
    auth_client.put(url, json={'addresses': []})
    assert auth_client.get(f'{BASE}/paths/publications/{device.id}/0').json()['candidate_total'] == 0


def test_assets_require_permission_and_duplicate_names_do_not_resolve(auth_client, client_as, db_session, inventory):
    _, _, _, _, device, _ = inventory
    db_session.add(Asset(name='edge.example', fqdn='edge.example', ip='10.0.0.5'))
    db_session.commit()
    endpoint = f'{BASE}/paths/publications/{device.id}/0'
    assert client_as({'radar': 'read'}).get(endpoint).json()['candidate_total'] == 0
    both = client_as({'radar': 'read', 'assets': 'read'})
    path = both.get(endpoint).json()
    assert path['candidate_total'] == 1 and path['candidates'][0]['asset']['name'] == 'edge.example'
    db_session.add(Asset(name='duplicate', fqdn='edge.example', ip='10.0.0.6'))
    db_session.commit()
    assert both.get(endpoint).json()['candidate_total'] == 0


def test_old_nettrace_snapshot_rejected_and_nginx_history_labelled(auth_client, db_session, inventory):
    server, snap, _, _, device, cfg = inventory
    newer = RadarSnapshot(server_id=server.id, filename='edge.example.conf', sha256='next', original_encrypted='secret', document=snap.document)
    db_session.add(newer)
    db_session.flush()
    server.latest_snapshot_id = newer.id
    db_session.commit()
    path = auth_client.get(f'{BASE}/paths/nginx/{snap.id}/0').json()
    assert any('исторический' in w for w in path['warnings'])
    cfg.latest_snapshot_id = None
    db_session.commit()
    assert auth_client.get(f'{BASE}/paths/publications/{device.id}/0').status_code == 409


def test_unknown_nat_ports_and_unsupported_sources_stay_explicit(auth_client, db_session, inventory):
    server, _, _, _, device, _ = inventory
    auth_client.put(f'{BASE}/nginx/servers/{server.id}/addresses', json={'addresses': ['10.0.0.5']})
    device.document = {**device.document, 'publications': [{**device.document['publications'][0], 'kind': 'port_forward'}]}
    db_session.commit()
    path = auth_client.get(f'{BASE}/paths/publications/{device.id}/0').json()
    assert path['candidates'][0]['public_port'] is None and any('Порт после NAT' in w for w in path['warnings'])
    device.document = {**device.document, 'publications_meta': {'status': 'no_topology'}, 'publications': []}
    db_session.commit()
    listing = auth_client.get(BASE+'/paths/publications').json()
    assert listing['total'] == 0 and listing['incomplete_devices'] == 1


@pytest.mark.parametrize('address', ['0.0.0.0', '0.1.2.3', '127.0.0.1', '::1', '10.0.0.0/24', '224.0.0.1'])
def test_binding_rejects_unknown_or_non_host_addresses(auth_client, inventory, address):
    server = inventory[0]
    assert auth_client.put(f'{BASE}/nginx/servers/{server.id}/addresses', json={'addresses': [address]}).status_code == 422


def test_non_http_and_tls_mismatch_do_not_join_nginx_and_internal_is_labelled(auth_client, db_session, inventory):
    _server, _snap, _internal, inner_snap, _device, _cfg = inventory
    _, fastcgi = nginx(db_session, 'fastcgi.example', 'http { server { listen 80; location / { fastcgi_pass inside.example:8080; } } }')
    assert auth_client.get(f'{BASE}/paths/nginx/{fastcgi.id}/0').json()['targets'][0]['candidates'] == []
    _, tls = nginx(db_session, 'tls.example', 'http { server { listen 80; location / { internal; proxy_pass https://inside.example:8080; } } }')
    response = auth_client.get(f'{BASE}/paths/nginx/{tls.id}/0').json()
    assert response['targets'][0]['candidates'] == []
    assert any('internal' in w for w in response['warnings'])
    _, plain = nginx(db_session, 'plain.example', 'http { server { listen 80; location / { proxy_pass http://inside.example:8080; } } }')
    assert auth_client.get(f'{BASE}/paths/nginx/{plain.id}/0').json()['targets'][0]['candidates'][0]['snapshot_id'] == inner_snap.id

def test_publication_search_matches_protocol_names_lists_and_ranges(auth_client, db_session, inventory):
    device = inventory[4]
    pub = device.document['publications'][0]
    services = [('tcp', '440-445'), ('udp', '53,443'), ('tcp', '8443'), ('any', 'any')]
    device.document = {**device.document, 'publications': [{**pub, 'protocol': proto, 'ports': ports} for proto, ports in services]}
    db_session.commit()
    def indices(query):
        rows = auth_client.get(BASE + '/paths/publications', params={'q': query}).json()['items']
        return [r['publication_index'] for r in rows]
    assert indices('https') == [0, 1, 3]
    assert indices('tcp/443') == indices('443/TCP') == [0, 3]
    assert indices('UDP/DNS') == [1, 3]
    assert indices('8443') == [2, 3]
    assert indices('external-fw') == indices('10.0.0.5') == [0, 1, 2, 3]
    assert indices('%') == []


def test_internet_checks_require_real_flow_external_interface_current_snapshot(auth_client, client_as, db_session, inventory):
    device = inventory[4]
    device.document = {**device.document, 'interfaces': [{'name': 'wan', 'zone_class': 'internet'},
        {'name': 'lan', 'zone_class': 'internal'}, {'name': 'extra', 'zone_class': 'unknown'}]}
    db_session.commit()
    url = f'{BASE}/nettrace/publications/{device.id}/0/internet'
    body = {'source': '93.184.216.34', 'interface': 'wan', 'port': 443, 'protocol': 'tcp'}
    reader = client_as({'radar': 'read'})
    assert reader.get(url).json()['interfaces'] == {'wan': 'internet', 'extra': 'unknown'}
    assert reader.post(url, json=body).status_code == 403
    for changes in [{'source': 'any'}, {'source': '192.168.1.1'}, {'interface': 'lan'}, {'protocol': 'udp'}, {'port': 8443}]:
        assert auth_client.post(url, json={**body, **changes}).status_code == 422
    queued = auth_client.post(url, json=body)
    assert queued.status_code == 202
    info = auth_client.get(url).json()
    recent, = info['recent']
    assert recent['id'] == queued.json()['id']
    assert recent['snapshot_set_id'] == info['snapshot_set_id']
    assert recent['request']['destination'] == {'address': '203.0.113.5', 'port': 443}
    assert recent['request']['source']['entry_device_id'] == device.device_id
    record = db_session.get(NettraceEvaluation, recent['id'])
    record.finished_at, record.response, record.verdict = dt.datetime.now(dt.UTC), {'paths': []}, 'conditional'
    db_session.commit()
    listing = auth_client.get(BASE + '/paths/publications', params={'with_checks': True}).json()
    assert listing['items'][0]['latest_check']['verdict'] == 'conditional'
    assert listing['items'][0]['latest_check']['request']['source']['address'] == body['source']
    found = reader.post('/api/search', json={'query':'203.0.113.5'}).json()['dossier']
    rule = next(n for n in found['external_access']['nodes'] if n['kind']=='nat')
    assert {'label':'Расчёт NetTrace','value':'Условно разрешён'} in rule['facts']
    device.document = {**device.document, 'publications': [{**device.document['publications'][0], 'ingress_interface': 'lan'}]}
    db_session.commit()
    assert auth_client.get(url).json()['interfaces'] == {}
    assert auth_client.post(url, json=body).status_code == 422
    inventory[5].latest_snapshot_id = None
    db_session.commit()
    assert auth_client.post(url, json=body).status_code == 409


def test_saved_publications_remain_readable_with_nettrace_offline(auth_client, db_session, inventory):
    device, cfg = inventory[4:]
    cfg.enabled, cfg.token_encrypted = False, ''
    device.document = {**device.document, 'device': {'name': device.name}, 'interfaces': []}
    db_session.commit()
    list_url = BASE + '/paths/publications'
    detail_url = list_url + f'/{device.id}/0'
    check_url = f'{BASE}/nettrace/publications/{device.id}/0/internet'
    listing = auth_client.get(list_url, params={'q': 'tcp/443', 'with_checks': True}).json()
    assert listing['total'] == 1 and listing['snapshot']['id'] == cfg.latest_snapshot_id
    assert listing['configured'] is False
    inv = auth_client.get(BASE + '/nettrace/inventory').json()
    assert inv['snapshot']['id'] == listing['snapshot']['id'] and not inv['configured']
    assert auth_client.get(detail_url).status_code == 200
    assert auth_client.get(check_url).json()['configured'] is False
    body = {'source': '93.184.216.34', 'interface': 'wan', 'port': 443, 'protocol': 'tcp'}
    assert auth_client.post(check_url, json=body).status_code == 409
    cfg.generation += 1
    db_session.commit()
    assert auth_client.get(list_url).json()['snapshot'] is None
    assert auth_client.get(BASE + '/nettrace/inventory').json()['snapshot'] is None
    assert auth_client.get(detail_url).status_code == 409
    assert auth_client.get(check_url).status_code == 409
    assert auth_client.get(f'{BASE}/nettrace/devices/{device.id}').status_code == 404


def test_publication_sort_is_global_numeric_and_stable(auth_client, db_session, inventory):
    device = inventory[4]
    pub = device.document['publications'][0]
    values = [('10.0.0.10', '192.0.2.2', 'tcp', '443'), ('10.0.0.2', '192.0.2.11', 'udp', '53'),
              ('10.0.0.100', '192.0.2.10', 'tcp', '80-120'), ('10.0.0.20', '192.0.2.4', 'tcp', '80-99'),
              ('object-x', '192.0.2.1', 'any', 'any'), ('10.0.0.2', '192.0.2.1', 'tcp', '80, 443')]
    first = [{**pub, 'external': ext, 'internal': addr, 'protocol': proto, 'ports': ports} for ext, addr, proto, ports in values]
    device.document = {**device.document, 'publications': first}
    other = NettraceDevice(snapshot_id=device.snapshot_id, device_id='22222222-2222-2222-2222-222222222222',
                           name='Alpha', document={**device.document, 'publications': [first[1]]})
    db_session.add(other)
    db_session.commit()
    url = BASE + '/paths/publications'

    def rows(sort, direction='asc', **params):
        response = auth_client.get(url, params={'sort': sort, 'direction': direction, **params})
        assert response.status_code == 200
        return [(r['device_row_id'], r['publication_index']) for r in response.json()['items']]

    ids = [(device.id, i) for i in range(len(first))]
    extra = (other.id, 0)
    by_ip = [ids[1], ids[5], extra, ids[0], ids[3], ids[2], ids[4]]
    assert rows('external') == by_ip
    assert rows('external', offset=2, limit=2) == by_ip[2:4]
    assert rows('internal', 'desc')[:3] == [ids[1], extra, ids[2]]
    assert rows('ports') == [ids[1], extra, ids[3], ids[2], ids[5], ids[0], ids[4]]
    assert rows('ports', 'desc', q='tcp') == [ids[0], ids[5], ids[2], ids[3], ids[4]]
    assert rows('firewall')[0] == extra and rows('firewall', 'desc')[-1] == extra
    assert rows('protocol')[0] == ids[4] and rows('protocol', 'desc')[:2] == [ids[1], extra]
    assert auth_client.get(url, params={'sort': 'invalid'}).status_code == 422
    assert auth_client.get(url, params={'direction': 'invalid'}).status_code == 422


def test_publication_hosts_exact_addresses_sort_search_and_rights(inventory, db_session, client_as):
    server, snapshot, _, _, device, _ = inventory
    db = db_session
    addr = '10.0.0.5'
    alpha = Asset(name='alias-a', fqdn='alpha.example', ip='10.0.2.1', preserved_ips=[addr])
    beta = Asset(name='beta', ip=addr)
    stale = Asset(name='old', ip='10.0.2.3')
    db.add_all([alpha, beta, stale])
    db.flush()
    now = dt.datetime.now(dt.UTC)
    db.add_all([
        Asset(name='merged', ip=addr, merged_into=alpha.id),
        AssetObservation(asset_id=alpha.id, source='vm', source_key='active-a', seen_at=now, ips=[addr, '10.0.0.9']),
        AssetObservation(asset_id=stale.id, source='vm', source_key='gone', ip=addr, seen_at=now, gone_at=now),
        RadarAddressBinding(server_id=server.id, addresses=[addr, '10.0.0.6']),
    ])
    base = device.document['publications'][0]
    device.document = {**device.document, 'publications': [{**base, 'internal': x} for x in
                      (addr, '10.0.0.6', '10.0.0.9/32', '10.0.0.0/24', 'unresolved', '10.0.2.3')]}
    db.commit()
    url = BASE + '/paths/publications'
    client = client_as({'assets': 'read', 'radar': 'read'})

    def lookup(**params):
        response = client.get(url, params=params)
        assert response.status_code == 200, response.text
        return response.json()

    by_ip = {row['publication']['internal']: row['servers'] for row in lookup()['items']}
    assert [h['name'] for h in by_ip[addr]] == ['alpha.example', 'beta']
    assert by_ip['10.0.0.9/32'][0]['id'] == alpha.id
    assert by_ip['10.0.0.6'] == [{'id': snapshot.id, 'name': server.hostname, 'source': 'nginx', 'vip': False}]
    assert by_ip['10.0.0.0/24'] == by_ip['unresolved'] == []
    assert lookup(q='alias-a', limit=1, offset=1)['total'] == 2
    assert lookup(q='beta')['items'][0]['publication']['internal'] == addr
    assert lookup(sort='server', direction='desc', limit=1)['items'][0]['servers'][0]['name'] == 'old'
    assert lookup(sort='server', limit=1)['items'][0]['servers'][0]['name'] == 'alpha.example'
    assert lookup(sort='server', offset=50)['total'] == 6
    client = client_as({'radar': 'read'})
    assert lookup(q='alpha.example')['total'] == 0
    assert lookup(sort='server', q=addr)['items'][0]['servers'] == by_ip['10.0.0.6']
    assert lookup(q='old')['total'] == 0


def test_publication_host_names_for_shared_vip(inventory, db_session, auth_client):
    _, _, _, _, device, _ = inventory
    db = db_session
    group = HostLinkGroup(name='pair', actor='test')
    left, right = Asset(name='node-1', ip='10.0.0.1'), Asset(name='node-2', ip='10.0.0.2')
    db.add_all([group, left, right])
    db.flush()
    addr = device.document['publications'][0]['internal']
    db.add_all([HostLinkMember(group_id=group.id, asset_id=a.id) for a in (left, right)])
    db.add(HostEndpoint(group_id=group.id, kind='vip', address=addr))
    db.commit()
    result = auth_client.get(BASE + '/paths/publications', params={'q': 'node-2'}).json()
    assert result['total'] == 1
    assert [(h['id'], h['vip']) for h in result['items'][0]['servers']] == [(left.id, True), (right.id, True)]


def test_publication_vm_severity_by_host_and_global_sort(inventory, db_session, client_as):
    _, _, _, _, device, _ = inventory
    db = db_session
    pub = device.document['publications'][0]
    shared_ip = pub['internal']
    main = Asset(name='srv-a', ip=shared_ip)
    sibling = Asset(name='srv-b', ip=shared_ip)
    sbom = Asset(name='srv-c', ip='10.0.0.6')
    unknown = Asset(name='srv-d', ip='10.0.0.7')
    # An unrelated VM host shares the IP, and an older observation points to it.
    primary, clean, old = [VmHost(hostname=n, ip=shared_ip) for n in ['srv-a', 'srv-b', 'old']]
    cves = [f'CVE-2026-{i}' for i in range(3001, 3005)]
    db.add_all([main, sibling, sbom, unknown, primary, clean, old, *(VmCve(cve_id=c) for c in cves)])
    db.flush()
    now = dt.datetime.now(dt.UTC)
    for asset, host in [(main, primary), (sibling, clean), (unknown, old)]:
        db.add(AssetObservation(asset_id=asset.id, source='vm', source_key=f'{host.hostname}|{host.ip}',
                                seen_at=now, gone_at=now if host is old else None))
    db.add_all([VmHostCve(host_id=primary.id, cve_id=cve, risk=score) for cve, score in zip(cves, [48, 80, 85, 99])])
    db.add(VmHostCve(host_id=old.id, cve_id=cves[0], risk=100))
    db.add(VmSbomConfirmedCve(asset_id=sbom.id, cve_id=cves[0], risk=80))
    db.add(VmSbomConfirmedCve(asset_id=main.id, cve_id=cves[2], risk=80))
    state = FindingState(module='vm', scope_id=0, key=f'{primary.hostname}|{primary.ip}|{cves[-1]}', status='resolved')
    db.add(state)
    db.flush()
    db.add(VmFindingStateRef(state_id=state.id, hostname=primary.hostname, ip=primary.ip, cve_id=cves[-1]))
    device.document = {**device.document, 'publications': [{**pub, 'internal': ip} for ip in (unknown.ip, sbom.ip, shared_ip)]}
    db.commit()
    url = BASE + '/paths/publications'
    client = client_as({'assets': 'read', 'vm': 'read', 'radar': 'read'})

    def rows(**params):
        response = client.get(url, params=params)
        assert response.status_code == 200, response.text
        return response.json()['items']

    servers = {h['id']: h for row in rows() for h in row['servers']}
    assert (servers[main.id]['vm_score'], servers[main.id]['vm_level']) == (85, 'critical')
    assert (servers[sbom.id]['vm_score'], servers[sbom.id]['vm_level']) == (80, 'high')
    assert servers[sibling.id]['vm_score'] is None
    assert 'vm_score' not in servers[unknown.id]
    for group_by in ('internal', 'server'):
        for severity, expected in [('critical', main), ('high', sbom), ('clean', sibling), ('unknown', unknown)]:
            params = {'overview': True, 'group_by': group_by, 'severity_filter': severity, 'sort': 'severity'}
            filtered = client.get(url, params=params).json()['groups']
            assert len(filtered) == 1
            assert [host['id'] for host in filtered[0]['servers']] == [expected.id]
    for sort in ('external', 'server', 'severity'):
        visible = {h['id']: h for row in rows(overview=True, sort=sort) for h in row['servers']}
        assert (visible[main.id]['vm_high'], visible[main.id]['vm_critical']) == (1, 1)
        assert (visible[sibling.id]['vm_high'], visible[sibling.id]['vm_critical']) == (0, 0)
        assert (visible[sbom.id]['vm_high'], visible[sbom.id]['vm_critical']) == (1, 0)
        assert 'vm_high' not in visible[unknown.id]
    def dossier_risk(asset):
        response = client.post('/api/search', json={'query': asset.name, 'entity_id': f'host:{asset.id}'})
        assert response.status_code == 200
        return response.json()['dossier']['entity']['risk']

    assert dossier_risk(main) == {'source': 'VM', 'state': 'open', 'level': 'critical',
                                  'reason': '1 критическая · 1 высокая'}
    assert dossier_risk(sbom)['level'] == 'high'
    assert dossier_risk(sibling)['state'] == 'clear'
    assert dossier_risk(unknown)['state'] == 'unknown'
    for asset in (main, sbom):
        items = client.get('/api/vm/vulns', params={'asset_id': asset.id, 'sort': 'risk_desc'}).json()['items']
        assert (items[0]['risk'], items[0]['level']) == (servers[asset.id]['vm_score'], servers[asset.id]['vm_level'])
    assert rows(sort='severity', direction='desc', limit=1)[0]['publication']['internal'] == shared_ip
    assert rows(sort='severity', direction='asc', limit=1)[0]['publication']['internal'] == sbom.ip
    assert rows(sort='severity', direction='desc', limit=1, offset=2)[0]['publication']['internal'] == unknown.ip
    assert rows(q='srv-a')[0]['servers'][0]['vm_score'] == 85
    client = client_as({'assets': 'read', 'radar': 'read'})
    limited = client.get(url, params={'overview': True, 'group_by': 'server', 'severity_filter': 'critical'})
    assert limited.status_code == 200 and limited.json()['total'] == 0
    assert client.get(url, params={'overview': True, 'group_by': 'server', 'severity_filter': 'high'}).status_code == 403
    assert dossier_risk(main) is None
    assert all({'vm_score', 'vm_level', 'vm_high', 'vm_critical'}.isdisjoint(h) for row in rows(sort='severity', overview=True) for h in row['servers'])
    client = client_as({'vm': 'read', 'radar': 'read'})
    assert all(not row['servers'] for row in rows(sort='severity'))


def test_wildcard_uses_existing_config_addresses_and_exact_asset_ips(inventory, db_session, client_as):
    server, snapshot, _, _, device, _ = inventory
    addr = device.document['publications'][0]['internal']
    db = db_session
    config = f"http {{ map $server_addr $tag {{{addr} int;}} server {{listen 443 ssl;}} }}"
    snapshot.document = parse_dump(server.hostname + '.conf', config)
    db.commit()
    url = f'{BASE}/paths/publications/{device.id}/0'
    reader = client_as({'radar': 'read'})
    both = client_as({'radar': 'read', 'assets': 'read'})

    def evidence(client):
        return [r['evidence'] for r in client.get(url).json()['candidates']]

    assert evidence(reader) == ['server_addr_map']
    hint_only = reader.get(BASE + '/paths/publications', params={'overview': True}).json()['items'][0]
    assert hint_only['nginx_incomplete'] and not hint_only['nginx_destinations']
    assert {r['code'] for r in hint_only['nginx_destination_reasons']} == {'address_hint'}
    listing = BASE + '/paths/publications'
    assert reader.get(listing).json()['items'][0]['servers'] == []
    a = Asset(name='edge', fqdn=server.hostname, ip='10.1.1.1', preserved_ips=[addr])
    db.add(a)
    db.commit()
    assert evidence(both) == ['assets']
    a.preserved_ips = []
    now = dt.datetime.now(dt.UTC)
    obs = AssetObservation(asset_id=a.id, source='vm', source_key='edge', ips=[addr], seen_at=now)
    db.add(obs)
    db.commit()
    assert evidence(both) == ['assets']
    obs.gone_at = now
    db.commit()
    assert evidence(both) == ['server_addr_map']
    snapshot.document = parse_dump(server.hostname+'.conf', config + f' stream {{server {{listen {addr}:1812 udp;}}}}')
    db.commit()
    assert evidence(reader) == ['config_listen']
    names = reader.get(listing).json()['items'][0]['servers']
    assert [h['name'] for h in names] == [server.hostname]
    snapshot.document = parse_dump(server.hostname+'.conf', f'http {{ server {{listen 443 ssl; listen {addr}:443 ssl;}} }}')
    db.commit()
    assert evidence(reader) == ['listen']


def test_saved_original_supplies_map_evidence_without_reimport(inventory, db_session, client_as):
    import hashlib

    from api.crypto import encrypt

    server, snap, _, _, device, _ = inventory
    addr = device.document['publications'][0]['internal']
    config = f'http {{map $server_addr $label {{{addr} int;}} server {{listen 443 ssl;}}}}'
    old = parse_dump(server.hostname + '.conf', config)
    old.pop('server_addr_hints')
    snap.document = {**old, 'parser_version': 3}
    snap.sha256 = hashlib.sha256(config.encode()).hexdigest()
    snap.original_encrypted = encrypt(config)
    db_session.commit()
    url = f'{BASE}/paths/publications/{device.id}/0'
    reader = client_as({'radar': 'read'})
    assert reader.get(url).json()['candidates'][0]['evidence'] == 'server_addr_map'
    assert 'server_addr_hints' not in db_session.get(RadarSnapshot, snap.id).document
    snap.original_encrypted = ''
    db_session.commit()
    assert reader.get(url).json()['candidate_total'] == 0


def test_overview_follows_nginx_chain_and_deduplicates_addresses(inventory, db_session, auth_client):
    _, snap, _, inner, device, _ = inventory
    snap.document = parse_dump('edge.example.conf', """
      http { server { listen 10.0.0.5:443 ssl;
        location /a { proxy_pass http://inside.example:8080; }
        location /b { proxy_pass http://10.7.7.3:8000; }
      } }
      stream { server { listen 10.0.0.5:443 udp; proxy_pass 10.7.8.9:5353; } }
    """)
    inner.document = parse_dump('inside.example.conf', """
      http { upstream app { server 10.7.7.3:8090; server 10.7.7.3:9000; server 10.7.7.8:8000 down; }
        server { listen 8080;
          location / { proxy_pass http://app; }
          location /self { proxy_pass http://127.0.0.1:8080; }
          location /more { proxy_pass http://unix:/run/app.sock:; }
        }
        server { listen unix:/run/app.sock; location / { proxy_pass http://10.7.7.4; } }
      }
    """)
    pub = device.document['publications'][0]
    device.document = {**device.document, 'publications': [
        pub, {**pub, 'protocol': 'udp'}, {**pub, 'ports': '80'}, {**pub, 'nat_rule_id': 'missing'}]}
    db_session.commit()
    url = BASE + '/paths/publications'
    rows = {r['publication_index']: r for r in auth_client.get(url, params={'overview': True}).json()['items']}
    assert rows[0]['nginx_destinations'] == ['10.7.7.3', '10.7.7.4']
    assert rows[0]['nginx_incomplete']  # loopback returns to the same listener
    assert [(r['code'], r['location']) for r in rows[0]['nginx_destination_reasons']] == [('cycle', '/self')]
    assert rows[1]['nginx_destinations'] == ['10.7.8.9'] and not rows[1]['nginx_incomplete']
    assert rows[1]['nginx_destination_reasons'] == []
    assert rows[2]['nginx_destinations'] == [] and not rows[2]['nginx_incomplete']
    assert rows[3]['nginx_destinations'] == [] and rows[3]['nginx_incomplete']
    assert [r['code'] for r in rows[3]['nginx_destination_reasons']] == ['nat_port']
    assert 'nginx_destinations' not in auth_client.get(url).json()['items'][0]


def test_overview_explains_only_affected_routes_and_publications(inventory, db_session, client_as, monkeypatch):
    _, snap, _, _, device, _ = inventory
    snap.document = parse_dump('edge.example.conf', """
        http { server { listen 10.0.0.5:443 ssl; server_name api.example;
          location /known { proxy_pass http://10.7.7.3; }
          location /files { proxy_pass http://user:dummy-password@$backend/path?hidden-query; }
        } }
        stream { server { listen 10.0.0.5:443 udp; } }
    """)
    pub = device.document['publications'][0]
    device.document = {**device.document, 'publications': [
        pub, pub, {**pub, 'nat_rule_id': 'missing'}, {**pub, 'protocol': 'udp'}, {**pub, 'ports': '80'}]}
    db_session.commit()
    reader = client_as({'radar': 'read'})
    url = BASE + '/paths/publications'
    for mode in ('internal', 'server'):
        reply = reader.get(url, params={'overview': True, 'group_by': mode})
        assert reply.status_code == 200 and 'dummy-password' not in reply.text and 'hidden-query' not in reply.text
        group, = reply.json()['groups']
        assert group['nginx_destination_hosts'][0]['addresses'] == ['10.7.7.3']
        reasons = group['nginx_destination_reasons']
        assert sorted(r['code'] for r in reasons) == ['nat_port', 'no_targets', 'variable']
        variable = next(r for r in reasons if r['code'] == 'variable')
        assert (variable['server'], variable['site'], variable['location'], variable['detail']) == (
            'edge.example', 'api.example', '/files', '$backend')
        assert variable['file'] and variable['line'] > 0
        assert next(r for r in reasons if r['code'] == 'no_targets')['site'].startswith('stream')
        assert {s['publication_index']: [reasons[i]['code'] for i in s.get('reason_indices', [])]
                for m in group['mappings'] for s in m['sources']} == {
                    0: ['variable'], 1: ['variable'], 2: ['nat_port'], 3: ['no_targets'], 4: []}

    def oversized(*args):
        raise HTTPException(413, 'test')
    monkeypatch.setattr(import_module('api.modules.radar.path_router'), 'nginx_catalog', oversized)
    rows = reader.get(url, params={'overview': True}).json()['items']
    assert all(r['nginx_incomplete'] and [why['code'] for why in r['nginx_destination_reasons']] == ['catalog_limit']
               for r in rows)


def test_overview_destination_hosts_use_terminal_asset_and_scope_local_addresses(inventory, db_session, client_as):
    _, snap, _, inner, _, _ = inventory
    snap.document = parse_dump('edge.example.conf', """
      http { server { listen 10.0.0.5:443 ssl;
        location /a { proxy_pass http://inside.example:8080; }
        location /b { proxy_pass http://10.7.7.3:8000; }
        location /c { proxy_pass http://APP.EXAMPLE:8081; }
        location /d { proxy_pass http://127.0.0.1:8001; }
        location /e { proxy_pass http://10.7.7.9; }
        location /f { proxy_pass http://common; }
      } }
    """)
    inner.document = parse_dump('inside.example.conf', """
      http { server { listen 8080;
        location /a { proxy_pass http://127.0.0.1:8001; }
        location /b { fastcgi_pass unix:/run/app.sock; }
      } }
    """)
    app = Asset(name='app', fqdn='app.example', ip='10.1.1.1', preserved_ips=['10.7.7.3'])
    edge = Asset(name='edge', fqdn='edge.example', ip='10.0.0.5')
    inside = Asset(name='inside', fqdn='inside.example', ip='10.0.0.6')
    decoy = Asset(name='wrong-loopback-owner', ip='127.0.0.1')
    alias1, alias2 = [Asset(name='common', fqdn='common.'+domain, ip=ip)
                      for domain, ip in [('a.test', '10.7.8.1'), ('b.test', '10.7.8.2')]]
    cve = 'CVE-2026-3210'
    db_session.add_all([app, edge, inside, decoy, alias1, alias2, VmCve(cve_id=cve)])
    db_session.flush()
    for asset, risk in [(app, 85), (inside, 80), (edge, 48)]:
        db_session.add(VmSbomConfirmedCve(asset_id=asset.id, cve_id=cve, risk=risk))
    db_session.commit()

    def overview(rights):
        resp = client_as({'radar': 'read', **rights}).get(BASE + '/paths/publications', params={'overview': True})
        assert resp.status_code == 200
        items = resp.json()['items'][0]['nginx_destination_hosts']
        return ({d['server']['name']: d for d in items if d['server']},
                {d['addresses'][0]: d for d in items if not d['server']}, len(items))

    names, raw, count = overview({'vm': 'read', 'assets': 'read'})
    assert count == len(names) + len(raw) == 5
    assert set(raw) == {'10.7.7.9', 'common'} and raw['common']['ambiguous']
    assert names['app.example']['addresses'] == ['10.7.7.3', 'app.example']
    assert names['app.example']['server']['vm_level'] == 'critical'
    assert names['inside.example']['addresses'] == ['127.0.0.1', 'unix:/run/app.sock']
    assert names['inside.example']['server']['vm_level'] == 'high'
    assert names['edge.example']['addresses'] == ['127.0.0.1']
    assert names['edge.example']['server']['vm_score'] == 48
    names, _, _ = overview({'assets': 'read'})
    assert all('vm_level' not in d['server'] and 'vm_score' not in d['server'] for d in names.values())
    names, raw, _ = overview({'vm': 'read'})
    assert set(names) == {'edge.example', 'inside.example'}
    assert all(d['server']['source'] == 'nginx' and 'vm_score' not in d['server'] for d in names.values())
    assert '10.7.7.3' in raw and not raw['common']['ambiguous']


def test_search_exposes_complete_current_paths_from_either_end(inventory, db_session, client_as):
    server, _, _, _, device, _ = inventory
    db = db_session
    origin = Asset(name='edge', name_key='edge', fqdn='edge.example', ip='10.1.1.1', preserved_ips=['10.0.0.5'])
    backend = Asset(name='inside', name_key='inside', fqdn='inside.example', ip='10.0.7.7')
    db.add_all([origin, backend, RadarAddressBinding(server_id=server.id, addresses=['10.0.0.5'])])
    base = device.document['publications'][0]
    device.document = {**device.document, 'publications': [
        *[{**base, 'external': f'198.51.100.{i}'} for i in range(1, 106)],
        {**base, 'external': '203.0.113.42', 'internal': '10.99.0.1'}]}
    db.commit()

    client = client_as({'radar': 'read', 'assets': 'read'})
    for query in ('10.0.0.5', 'inside.example', '198.51.100.1'):
        response = client.post('/api/search', json={'query': query})
        assert response.status_code == 200
        dossier = response.json()['dossier']
        assert dossier and (query != '10.0.0.5' or dossier['entity']['id'] == f'host:{origin.id}')
        section = next(s for s in dossier['sections'] if s['id'] == 'external_access')
        assert len(section['items']) == (1 if query == '198.51.100.1' else 105)
        assert not section['has_more']
        graph = dossier['external_access']
        nodes = {n['id']: n for n in graph['nodes']}
        assert graph['anchors'] and set(graph['anchors']) <= nodes.keys()
        assert {n['kind'] for n in nodes.values()} == {'entry','nat','proxy','endpoint'}
        assert {'edge.example','inside.example','127.0.0.1'} <= {n['title'] for n in nodes.values()}
        assert not any(n['title'] == '203.0.113.42' for n in nodes.values())
        assert any(n['target'] and n['target']['id']==f'host:{backend.id}' for n in nodes.values())
        def pairs(start, end):
            return {(s['protocol'], s['port']) for e in graph['edges']
                    if nodes[e['source']]['title'] == start and nodes[e['target']]['title'] == end
                    for s in e['services']}
        assert pairs('edge.example', 'inside.example') == {('TCP', '8080')}
        assert pairs('inside.example', '127.0.0.1') == {('TCP', '9000')}
        assert pairs('10.0.0.5', 'edge.example') == {('TCP', '443')}
        assert all(e['source'] in nodes and e['target'] in nodes for e in graph['edges'])
        assert 'not-returned' not in response.text

    reader = client_as({'radar':'read'})
    body = reader.post('/api/search', json={'query':'198.51.100.1'}).json()['dossier']
    assert body['entity']['id'].startswith('radar:') and all(n['target'] is None for n in body['external_access']['nodes'])
    hidden = client_as({'assets':'read'}).post('/api/search', json={'query':'inside.example'}).json()['dossier']
    assert hidden['external_access'] is None
    assert all(s['id'] != 'external_access' for s in hidden['sections'])


def test_search_does_not_attribute_other_branches_or_invent_access(inventory, db_session, client_as):
    server, _, _, _, device, _ = inventory
    db = db_session
    nginx(db, 'second-entry.example', 'http { server { listen 10.1.8.8:443 ssl; '
          'location /a { proxy_pass http://target.example:80; } '
          'location /b { proxy_pass http://sibling.example:80; } '
          'location /private { internal; proxy_pass http://private.example:80; } } }')
    base = device.document['publications'][0]
    device.document = {**device.document, 'publications': [base, {**base, 'external':'203.0.113.8','internal':'10.1.8.8'},
        {**base, 'external':'203.0.113.9','internal':'10.1.8.8','nat_rule_id':'missing'}]}
    db.add(RadarAddressBinding(server_id=server.id, addresses=['10.0.0.5']))
    db.commit()
    client = client_as({'radar':'read'})
    def search(query):
        return client.post('/api/search', json={'query': query}).json()['dossier']
    body = search('target.example')
    assert body is not None
    titles = {n['title'] for n in body['external_access']['nodes']}
    assert {'203.0.113.8','second-entry.example','target.example'} <= titles
    assert not {'203.0.113.9','203.0.113.5','sibling.example','private.example'} & titles
    assert search('private.example') is None
    opaque = search('203.0.113.9')
    assert not any(n['kind']=='proxy' for n in opaque['external_access']['nodes'])
    assert 'не определена' in opaque['sections'][0]['note']
    edges = opaque['external_access']['edges']
    assert next(e for e in edges if e['label'] == 'Трансляция NAT')['services'] == []
    assert next(e for e in edges if e['label'] == 'TCP 443')['services'] == [{'protocol': 'TCP', 'port': '443'}]


def test_search_external_observation_independent_of_publication(inventory, db_session, client_as):
    import json

    from api.db.models import AppSetting
    from api.modules.radar.scanfactory import SNAPSHOT
    db_session.add(AppSetting(key=SNAPSHOT, value_json=json.dumps({
        'imported_at':'2026-02-01T10:00:00+00:00', 'ips':['203.0.113.5','198.51.100.11'],
        'project':'fixture', 'complete':True})))
    db_session.commit()
    reader = client_as({'radar':'read'})
    combined = reader.post('/api/search', json={'query':'10.0.0.5'}).json()['dossier']
    graph = combined['external_access']
    observation, = [n for n in graph['nodes'] if n['kind']=='sensor']
    assert observation['title']=='203.0.113.5' and observation['observed_at']
    observed = [e for e in graph['edges'] if e['source'] == observation['id']]
    assert observed and all(e['services'] == [] for e in observed)
    inventory[5].latest_snapshot_id = None
    db_session.commit()
    standalone = reader.post('/api/search', json={'query':'198.51.100.11'}).json()['dossier']
    assert [n['kind'] for n in standalone['external_access']['nodes']] == ['sensor']
    assert standalone['entity']['href']=='/radar/scanfactory'
    assert reader.post('/api/search', json={'query':'198.51.100.1'}).json()['dossier'] is None
    assert client_as({}).post('/api/search', json={'query':'198.51.100.11'}).json()['dossier'] is None


def test_search_exact_rule_ip_without_asset_or_publication(inventory, db_session, client_as):
    _, _, _, _, device, _ = inventory
    def resolved(*ips):
        return {"value": "pool", "resolved": True, "addresses": list(ips)}

    device.document = {**device.document, "publications": [], "publications_meta": {"status": "no_topology"},
        "rules": [{"id": "outbound/#7", "service": "Original",
                   "source": {"original": resolved("192.0.2.7/32", "192.0.2.8"),
                              "translated": resolved("203.0.113.9")},
                   "destination": {"original": resolved("10.9.9.9"), "translated": {"value": "Original"}}},
                  {"id": "v6", "destination": {
                      "original": {"value": "2001:Db8:0000:0000:0000:0000:0000:0001/128"},
                      "translated": {"value": "pool", "resolved": False, "addresses": ["192.0.2.200"]}}}]}
    db_session.commit()
    client = client_as({"radar": "read"})
    for query, label in (("192.0.2.7", "Источник до NAT"), ("203.0.113.9", "Источник после NAT"),
                         ("2001:db8::1", "Назначение до NAT")):
        response = client.post("/api/search", json={"query": query, "kind": "ip"})
        assert response.status_code == 200
        dossier = response.json()["dossier"]
        assert dossier["entity"]["id"].startswith("radar:query:")
        assert dossier["entity"]["href"].startswith(f"/radar/nettrace?device={device.id}&rule=")
        graph = dossier["external_access"]
        assert label in {e["label"] for e in graph["edges"]}
        assert all(n["target"] is None for n in graph["nodes"])
        titles = {n["title"] for n in graph["nodes"]}
        assert query in titles and "10.9.9.9" not in titles and "192.0.2.200" not in titles
        if query == "192.0.2.7":
            assert "203.0.113.9" in titles and "192.0.2.8" not in titles
            assert "rule=outbound%2F%237" in dossier["entity"]["href"]
    for query in ("192.0.2.99", "192.0.2.200"):
        assert client.post("/api/search", json={"query": query, "kind": "ip"}).json()["dossier"] is None
    assert client_as({}).post("/api/search", json={"query": "192.0.2.7", "kind": "ip"}).json()["dossier"] is None


def test_radar_link_to_shared_ip_opens_address_graph_and_preserves_asset_choices(inventory, db_session, client_as):
    address = "203.0.113.5"
    db_session.add_all([Asset(name="shared-a", ip=address), Asset(name="shared-b", ip=address)])
    db_session.commit()
    client = client_as({"radar": "read", "assets": "read"})
    request = {"query": address, "kind": "ip"}
    assert client.post("/api/search", json=request).json()["dossier"] is None
    opened = client.post("/api/search", json={**request, "radar_address": True}).json()
    assert len(opened["matches"]) == 2
    assert opened["dossier"]["entity"]["id"].startswith("radar:query:")
    assert any(n["kind"] == "nat" for n in opened["dossier"]["external_access"]["nodes"])


def test_search_reports_udp_ranges_and_preserves_unix_sockets_without_network_ports(inventory, db_session, client_as):
    server, snapshot, _, _, device, _ = inventory
    conf = ('stream { server { listen 10.0.0.5:53 udp; proxy_pass 10.7.8.9:5353; } } '
            'http { server { listen 10.0.0.5:443 ssl; location / { proxy_pass http://unix:/tmp/app.sock:/; } } }')
    snapshot.document = parse_dump(server.hostname + '.conf', conf)
    original = device.document['publications'][0]
    device.document = {**device.document, 'publications': [
        original, {**original, 'external': '203.0.113.53', 'protocol': 'udp', 'ports': '53,1000-1050,53'}]}
    db_session.commit()
    client = client_as({'radar': 'read'})
    def graph(ip):
        return client.post('/api/search', json={'query': ip}).json()['dossier']['external_access']
    udp = graph('203.0.113.53')
    edges = udp['edges']
    publication = next(e for e in edges if e['label'].startswith('UDP '))
    assert publication['services'] == [{'protocol': 'UDP', 'port': '53'}, {'protocol': 'UDP', 'port': '1000-1050'}]
    dest = next(n['id'] for n in udp['nodes'] if n['title'] == '10.7.8.9')
    assert next(e for e in edges if e['target'] == dest)['services'] == [{'protocol': 'UDP', 'port': '5353'}]
    local = graph('203.0.113.5')
    socket = next(n['id'] for n in local['nodes'] if 'app.sock' in n['title'])
    assert next(e for e in local['edges'] if e['target'] == socket)['services'] == []


def test_search_keeps_proxy_cycle_and_every_distinct_terminal_port(inventory, db_session, client_as):
    server, snapshot, _, _, _, _ = inventory
    conf = ('http { server { listen 10.0.0.5:443 ssl; '
            'location /loop { proxy_pass https://10.0.0.5:443; } '
            'location /a { proxy_pass http://apps.example:8000; } '
            'location /b { proxy_pass http://apps.example:9000; } } }')
    snapshot.document = parse_dump(server.hostname+'.conf', conf)
    db_session.commit()
    data = client_as({'radar':'read'}).post('/api/search', json={'query':'203.0.113.5'}).json()['dossier']
    graph = data['external_access']
    assert len({n['id'] for n in graph['nodes']}) == len(graph['nodes'])
    assert any(e['source']==e['target'] and '/loop' in e['label'] for e in graph['edges'])
    ports = {f['value'] for n in graph['nodes'] if n['title']=='apps.example' for f in n['facts'] if f['label']=='Порт'}
    assert ports=={'8000','9000'}


def test_overview_groups_across_pages_firewalls_and_services(inventory, auth_client, client_as, db_session):
    _, _, _, _, device, cfg = inventory
    pub = device.document['publications'][0]
    same = {**pub, 'nat_rule_id': 'different', 'ports': '0443'}
    # Copies straddle the old 50-record boundary and have different source IDs.
    pubs = [pub] * 52 + [{**pub, 'ports': '80-90'}, {**pub, 'internal': '10.0.0.6'},
                         {**pub, 'internal': '10.0.0.7'}, {**pub, 'internal': '10.0.0.8'}]
    device.document = {**device.document, 'publications': pubs}
    other = NettraceDevice(snapshot_id=device.snapshot_id, device_id='22222222-2222-2222-2222-222222222222',
                           name='secondary-fw', document={**device.document, 'publications': [same]})
    db_session.add_all([other, Asset(name='main', fqdn='srv.example', ip=pub['internal'], preserved_ips=['10.0.0.6']),
                        Asset(name='vip-alias', fqdn='vip-member.example', ip=pub['internal'])])
    db_session.commit()
    url = BASE + '/paths/publications'
    def groups(mode='internal', client=auth_client, **extra):
        response = client.get(url, params={'overview': True, 'group_by': mode, 'sort': 'internal', **extra})
        assert response.status_code == 200, response.text
        return response.json()

    for clustered in [False, True]:
        if clustered:
            payload = {'snapshot_id': cfg.latest_snapshot_id, 'revision': 0, 'groups': [
                {'name': 'fw-pair', 'members': [other.device_id, device.device_id]}]}
            assert auth_client.put(BASE + '/nettrace/clusters', json=payload).status_code == 200
        first = groups(limit=1)
        assert first['total'] == 4 and len(first['groups']) == 1
        root = first['groups'][0]
        assert root['key'] == 'ip:10.0.0.5'
        mapping = {m['publication']['ports']: m['sources'] for m in root['mappings']}
        assert len(mapping['443']) == 53 and len(mapping['80-90']) == 1
        assert {(r['device_row_id'], r['publication_index']) for r in mapping['443']} == {
            *((device.id, n) for n in range(52)), (other.id, 0)}
        assert groups(limit=1, offset=1)['groups'][0]['key'] == 'ip:10.0.0.6'
        assert groups(limit=1, offset=12)['total'] == 4 and groups(limit=1, offset=12)['groups'] == []
        assert groups(firewall='secondary')['groups'][0]['mappings'][0]['sources'][0]['source_name'] == other.name
        assert groups(port_filter=84, external_ip='203.0.113.', internal_ip='10.0.0.5',
                      protocol_filter='tcp')['groups'][0]['mappings'][0]['publication']['ports'] == '80-90'
        assert groups(port_filter=9000)['total'] == groups(protocol_filter='udp')['total'] == 0

    by_name = {g['key']: g for g in groups('server')['groups']}
    assert set(by_name) == {'name:srv.example', 'name:vip-member.example', 'ip:10.0.0.7', 'ip:10.0.0.8'}
    main = by_name['name:srv.example']
    assert {m['publication']['internal'] for m in main['mappings']} == {'10.0.0.5', '10.0.0.6'}
    assert [h['name'] for h in main['servers']] == ['srv.example']
    assert [g['key'] for g in groups('server', q='vip-alias')['groups']] == ['name:vip-member.example']
    restricted = groups('server', client_as({'radar': 'read'}))
    assert all(g['key'].startswith('ip:') and not g['servers'] for g in restricted['groups'])
    assert auth_client.get(url, params={'group_by': 'server'}).status_code == 422
