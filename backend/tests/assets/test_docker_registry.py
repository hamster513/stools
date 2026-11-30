from sqlalchemy import event

from api.modules.assets.models import AssetObservation, Network
from api.modules.assets.services.docker_registry import (
    docker_hosts,
    docker_registry,
    registry_hosts,
)
from api.modules.assets.services.networks import list_networks, network_detail
from tests.assets.test_docker_networks import NOW, host, vm_software


def test_registry_distinct_hosts_live_evidence_and_exact_ip_membership(db_session):
    db = db_session
    a, row = host(db)
    vm_software(db, row.source_key, 'docker-ce')
    duplicate = AssetObservation(asset_id=a.id, source='rt', source_key='rt-a', ip='172.17.0.1', seen_at=NOW)
    db.add(duplicate)
    b, rb = host(db, key='beta|10.1.1.2'); b.name = 'beta'; b.fqdn = 'beta.test'
    rb.ips = ['172.17.0.1', '172.17.0.1']; b.preserved_ips = ['172.31.255.255']
    vm_software(db, rb.source_key, 'Docker Desktop')
    _no_engine, rn = host(db, key='no-engine|10.1.1.3')
    vm_software(db, rn.source_key, 'docker-ce-cli')
    _gone, rg = host(db, key='gone|10.1.1.4'); rg.gone_at = NOW
    vm_software(db, rg.source_key, 'docker-ce')
    tombstone, rt = host(db, key='merged|10.1.1.5'); tombstone.merged_into = a.id
    vm_software(db, rt.source_key, 'docker-ce')
    db.flush()
    before = db.query(Network).count()
    assert docker_registry(db)['items'] == [
        {'cidr': '172.17.0.0/16', 'host_count': 2}, {'cidr': '172.18.0.0/16', 'host_count': 1},
        {'cidr': '172.31.0.0/16', 'host_count': 1},
    ]
    exact = registry_hosts(db, ['172.17.0.0/24', '172.17.19.0/24', '172.16.0.0/12', '172.16.0.0/16', '172.32.0.0/16', '::/0'])
    assert list(exact) == ['172.17.0.0/24']
    assert [h['id'] for h in exact['172.17.0.0/24']] == [a.id, b.id]
    assert all(h['ips'] == ['172.17.0.1'] for h in exact['172.17.0.0/24'])
    assert db.query(Network).count() == before  # discovery never creates or rebinds registry networks
    page = docker_hosts(db, '172.17.0.0/16', limit=1, offset=1)
    assert page['total'] == 2 and [h['id'] for h in page['items']] == [b.id]
    assert docker_hosts(db, '172.17.0.0/16', 1, 2) == {'total': 2, 'items': []}
    row.gone_at = NOW; db.flush()
    assert docker_registry(db)['items'] == [{'cidr': '172.17.0.0/16', 'host_count': 1}, {'cidr': '172.31.0.0/16', 'host_count': 1}]


def test_registry_existing_network_list_detail_and_api(db_session, client_as):
    db = db_session
    a, row = host(db); vm_software(db, row.source_key, 'docker-ce')
    exact = Network(cidr='172.17.0.0/24', title='Existing network', tags=['prod'])
    unrelated = Network(cidr='172.17.19.0/24')
    broad = Network(cidr='172.16.0.0/12')
    db.add_all([exact, unrelated, broad]); db.commit()
    body = list_networks(db, limit=100)
    counts = {n['cidr']: n['docker_host_count'] for n in body['items']}
    assert counts == {'172.17.0.0/24': 1, '172.17.19.0/24': 0, '172.16.0.0/12': 0}
    detail = network_detail(db, exact.id)
    assert detail['docker_host_count'] == 1 and detail['tags'] == ['prod'] and detail['assets'] == 0
    client = client_as({'assets': 'read'})
    assert client.get('/api/assets/networks/docker').json()['items'][0]['host_count'] == 1
    result = client.get('/api/assets/networks/docker/hosts', params={'cidr': '172.17.0.5/24', 'limit': 1})
    assert result.status_code == 200 and result.json()['items'][0]['id'] == a.id
    assert result.json()['items'][0]['source'] == 'vm_software'
    assert client.get('/api/assets/networks/docker/hosts', params={'cidr': 'bad'}).status_code == 422
    assert client.get('/api/assets/networks/docker/hosts', params={'cidr': '172.17.0.0/16', 'limit': 0}).status_code == 422
    assert client.get('/api/assets/networks/docker/hosts', params={'cidr': '172.17.0.0/16', 'offset': -1}).status_code == 422


def test_registry_batches_evidence_instead_of_querying_each_host(db_session):
    db = db_session
    for i in range(30):
        _a, row = host(db, key=f'batch-{i}|10.1.1.{i + 1}')
        vm_software(db, row.source_key, 'docker-ce')
    db.flush()
    statements = []
    def count_query(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement)
    bind = db.get_bind()
    event.listen(bind, 'before_cursor_execute', count_query)
    try:
        assert docker_registry(db)['items'][0]['host_count'] == 30
    finally:
        event.remove(bind, 'before_cursor_execute', count_query)
    assert len(statements) <= 5, f'{len(statements)} queries for 30 hosts'
