import datetime as dt

import pytest

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services.assets import asset_detail, merge_assets
from api.modules.assets.services.docker_networks import docker_networks
from api.modules.ksc.models import KscServer, KscSnapshot
from api.modules.ksc.software_models import KscSoftware, KscSoftwareInventory
from api.modules.vm.docker_models import VmDockerImage, VmDockerSnapshot
from api.modules.vm.sbom_models import VmPackageHost

NOW = dt.datetime(2026, 11, 30, tzinfo=dt.UTC)


def host(db, source='vm', key='alpha|10.1.1.1'):
    asset = Asset(name='alpha', ip='10.1.1.1')
    db.add(asset); db.flush()
    row = AssetObservation(asset_id=asset.id, source=source, source_key=key, name='alpha', ip=asset.ip,
                           ips=['10.1.1.1', '172.17.0.1', '172.18.0.1', '127.0.0.1', '::1'], seen_at=NOW)
    db.add(row); db.flush()
    return asset, row


def vm_software(db, key, name):
    db.add(VmPackageHost(kind='unix', source_key=key, hostname=key.partition('|')[0], ip='10.1.1.1',
                         os_name='Linux', packages=[{'name': name, 'version': '1'}], changed_at=NOW))
    db.flush()


@pytest.mark.parametrize('name', ['docker-ce', ' Docker Engine ', 'Docker Desktop', 'docker.io', 'moby-engine'])
def test_installed_runtime_classifies_only_requested_ranges(db_session, name):
    db = db_session; asset, row = host(db)
    row.ips = ['172.16.0.1', '172.32.0.1', '127.0.0.1', '::1', '2001:db8::1',
               *(f'172.{octet}.255.255' for octet in range(17, 32))]
    asset.preserved_ips = ['172.17.0.1']
    vm_software(db, row.source_key, name)
    result = docker_networks(db, asset, [row])
    assert [n['cidr'] for n in result] == [f'172.{octet}.0.0/16' for octet in range(17, 32)]
    assert result[0]['ips'] == ['172.17.0.1', '172.17.255.255']
    assert {n['source'] for n in result} == {'vm_software'}


@pytest.mark.parametrize('name', ['docker-ce-cli', 'docker-compose', 'python3-docker', 'containerd', 'Some software'])
def test_client_libraries_or_range_alone_do_not_establish_docker(db_session, name):
    db = db_session; asset, row = host(db)
    assert docker_networks(db, asset, [row]) == []
    vm_software(db, row.source_key, name)
    assert docker_networks(db, asset, [row]) == []


def test_evidence_is_scoped_to_current_source_identity(db_session):
    db = db_session; asset, row = host(db)
    vm_software(db, 'different-host|10.1.1.1', 'docker-ce')
    assert docker_networks(db, asset, [row]) == []
    vm_software(db, row.source_key, 'docker-ce')
    assert docker_networks(db, asset, [row])
    row.gone_at = NOW
    other = AssetObservation(asset_id=asset.id, source='rt', source_key='172.17.0.1', ip='172.17.0.1', seen_at=NOW)
    db.add(other); db.flush()
    assert docker_networks(db, asset, [row, other]) == []


def test_docker_inventory_is_evidence_even_without_package_inventory(db_session):
    db = db_session; asset, row = host(db)
    image = VmDockerImage(image_key='image', image_id='sha256:abc', title='test', tags=[], platform='linux',
                          status='unused', host_count=1, container_count=0, collected_at=NOW, search_text='',
                          details={'hosts': [{'hostname': 'different-host', 'ip': '10.1.1.1', 'containers': []}]})
    db.add_all([image, VmDockerSnapshot(id=1, collected_at=NOW, attempted_at=NOW, error='')]); db.flush()
    assert docker_networks(db, asset, [row]) == []
    image.details = {'hosts': [{'hostname': 'alpha', 'ip': '10.1.1.1', 'containers': []}]}
    db.flush()
    assert {n['source'] for n in docker_networks(db, asset, [row])} == {'vm_docker'}
    db.get(VmDockerSnapshot, 1).collected_at = None; db.flush()
    assert docker_networks(db, asset, [row]) == []
    db.get(VmDockerSnapshot, 1).collected_at = NOW; db.flush()
    row.gone_at = NOW
    assert docker_networks(db, asset, [row]) == []


def test_ksc_uses_latest_complete_inventory_of_correct_server_and_host(db_session):
    db = db_session
    server = KscServer(name='server'); db.add(server); db.flush()
    asset, row = host(db, 'ksc', f'{server.id}:host-key')
    old = KscSnapshot(server_id=server.id, collected_at=NOW-dt.timedelta(days=1), source='file')
    db.add(old); db.flush()
    inventory = KscSoftwareInventory(snapshot_id=old.id, host_id='host-key', host_name='alpha', status='complete')
    db.add(inventory); db.flush()
    db.add(KscSoftware(inventory_id=inventory.id, name='Docker Desktop', raw_json='{}')); db.flush()
    assert {n['source'] for n in docker_networks(db, asset, [row])} == {'ksc_software'}
    latest = KscSnapshot(server_id=server.id, collected_at=NOW, source='file'); db.add(latest); db.flush()
    assert docker_networks(db, asset, [row]) == []
    other_server = KscServer(name='other'); db.add(other_server); db.flush()
    other_snapshot = KscSnapshot(server_id=other_server.id, collected_at=NOW, source='file')
    db.add(other_snapshot); db.flush()
    other_inventory = KscSoftwareInventory(snapshot_id=other_snapshot.id, host_id='host-key', host_name='alpha', status='complete')
    db.add(other_inventory); db.flush()
    db.add(KscSoftware(inventory_id=other_inventory.id, name='Docker Desktop', raw_json='{}')); db.flush()
    assert docker_networks(db, asset, [row]) == []
    current = KscSoftwareInventory(snapshot_id=latest.id, host_id='other-host', host_name='other', status='complete')
    db.add(current); db.flush()
    db.add(KscSoftware(inventory_id=current.id, name='Docker Desktop', raw_json='{}')); db.flush()
    assert docker_networks(db, asset, [row]) == []
    current.host_id = 'host-key'; current.status = 'error'; db.flush()
    assert docker_networks(db, asset, [row]) == []
    current.status = 'complete'; db.flush()
    assert docker_networks(db, asset, [row])


def test_api_and_merge_keep_evidence_linked_to_original_vm_identity(db_session, client_as):
    db = db_session; asset, row = host(db)
    vm_software(db, row.source_key, 'docker-ce')
    target = Asset(name='different-canonical-name', ip='10.1.1.2'); db.add(target); db.flush()
    merge_assets(db, target.id, asset.id, 'analyst')
    db.commit()
    response = client_as({'assets': 'read'}).get(f'/api/assets/assets/{target.id}')
    assert response.status_code == 200, response.text
    assert [n['cidr'] for n in response.json()['docker_networks']] == ['172.17.0.0/16', '172.18.0.0/16']
    assert asset_detail(db, asset.id)['docker_networks'] == []
