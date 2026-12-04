import datetime as dt

from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services.host_report import (
    consolidate,
    software_report,
    vulnerability_report,
)
from api.modules.ksc.models import KscServer
from api.modules.vm.models import VmCve, VmFindingStateRef, VmHost, VmHostCve
from api.modules.vm.sbom_models import VmHostCoverage, VmPackageFeed, VmPackageHost
from api.modules.vm.services.query import asset_open_risk_scores
from api.modules.vm.services.settings import load_settings
from api.platform.findings.models import FindingState
from tests.assets.test_software_catalog import product, snapshot

NOW = dt.datetime.now(dt.UTC)


def inventory(db):
    asset = Asset(name='one'); other = Asset(name='other')
    s1 = KscServer(name='first'); s2 = KscServer(name='second')
    db.add_all([asset, other, s1, s2]); db.flush()
    db.add_all([AssetObservation(asset_id=asset.id, source='ksc', source_key=f'{s.id}:one', seen_at=NOW) for s in [s1, s2]])
    obs = AssetObservation(asset_id=asset.id, source='vm', source_key='one|10.0.0.1', seen_at=NOW)
    db.add(obs)
    snapshot(db, s1, {'one': [product('0.1', name='Old software')]}, days=-1)
    snapshot(db, s1, {'one': [product('1.0'), product('2.0')]})
    snapshot(db, s2, {'one': [product('1.0')]})
    db.add_all([VmPackageFeed(kind=k, checked_at=NOW, collected_at=NOW) for k in ['unix', 'software']])
    db.add_all([
        VmPackageHost(kind='software', source_key=obs.source_key, hostname='one', ip='10.0.0.1', os_name='Linux', changed_at=NOW,
                      packages=[{'name': 'Widget', 'version': '1.0'}, {'name': 'VM-only', 'version': '3.0'}]),
        VmPackageHost(kind='unix', source_key=obs.source_key, hostname='one', ip='10.0.0.1', os_name='Linux', changed_at=NOW,
                      packages=[{'name': 'openssl', 'version': '1:3.0.1-2', 'arch': 'x86_64'}, {'name': 'openssl', 'version': '1:3.0.1-2', 'arch': 'i686'}]),
    ]); db.commit()
    return asset, other, s1, s2, obs


def test_all_software_sources_versions_and_linux_packages(db_session, client_as):
    asset, _, s1, _, _ = inventory(db_session)
    client = client_as({'assets': 'read'})
    url = f'/api/assets/assets/{asset.id}/software/report'
    response = client.get(url)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['summary'] == {'total': 4, 'ksc': 2, 'vm': 3, 'packages': 1}
    assert len(data['sources']) == 4 and all(s['collected_at'] for s in data['sources'])
    widget = next(r for r in data['items'] if r['name'] == 'Widget' and r['version'] == '1.0')
    assert len(widget['sources']) == 3 and widget['publisher'] == 'Example'
    package = next(r for r in data['items'] if r['name'] == 'openssl')
    assert package['kinds'] == ['package'] and package['architectures'] == ['i686', 'x86_64']
    assert client.get(url, params={'source': 'vm'}).json()['total'] == 3
    assert client.get(url, params={'q': '1:3.0.1'}).json()['total'] == 1
    assert client.get(url, params={'q': '%'}).json()['total'] == 0
    assert len(client.get(url, params={'limit': 1, 'offset': 3}).json()['items']) == 1
    assert client.get(url, params={'source': 'invalid'}).status_code == 422
    assert client_as({'vm': 'read'}).get(url).status_code == 403
    snapshot(db_session, s1, {'one': []}, days=1)
    assert software_report(db_session, asset.id)['summary']['total'] == 3


def test_inventory_follows_merge_links_and_marks_stale_data(db_session):
    db = db_session
    asset, other, _, _, obs = inventory(db)
    db.get(VmPackageFeed, 'unix').error = 'timeout'; db.flush()
    report = software_report(db, asset.id)
    assert any(s['status'] == 'stale' for s in report['sources'])
    assert any(r['name'] == 'openssl' for r in report['items'])
    obs.asset_id = other.id; db.flush()
    assert software_report(db, asset.id)['summary']['vm'] == 0
    assert software_report(db, other.id)['summary']['vm'] == 3
    obs.gone_at = NOW; db.flush()
    assert software_report(db, other.id)['summary']['total'] == 0
    assert vulnerability_report(db, asset.id)['state'] == 'no_data'


def test_dedup_preserves_conflicting_publishers_versions_and_unnamed_rows():
    rows = [{'name': name, 'version': version, 'publisher': publisher, 'arch': '', 'kind': 'application',
             'source': 'ksc:1', 'key': str(i)} for i, (name, version, publisher) in enumerate([
                 ('Product', '1', 'A'), ('Product', '1', 'B'), ('Product', '1', ''), ('Product', '2', 'A'), ('', '', ''), ('', '', '')])]
    assert len(consolidate(rows)) == 6


def risk_fixture(db):
    asset = Asset(name='canonical')
    hosts = [VmHost(hostname='node'+str(i), ip='10.0.0.'+str(i+1)) for i in range(2)]
    db.add_all([asset, *hosts]); db.flush()
    for h in hosts:
        db.add(AssetObservation(asset_id=asset.id, source='vm', source_key=f'{h.hostname}|{h.ip}', seen_at=NOW))
    levels = load_settings(db).weights.levels
    scores = [levels.critical]*2 + [levels.high]*20 + [levels.medium]*100
    for i, score in enumerate(scores):
        cve = f'CVE-2026-{10000+i}'
        db.add(VmCve(cve_id=cve)); db.flush()
        db.add(VmHostCve(host_id=hosts[0].id, cve_id=cve, risk=score))
    db.add(VmHostCve(host_id=hosts[1].id, cve_id='CVE-2026-10000', risk=levels.high))
    db.add(VmCve(cve_id='CVE-2026-99999')); db.flush()
    db.add(VmHostCve(host_id=hosts[0].id, cve_id='CVE-2026-99999', risk=100))
    state = FindingState(module='vm', scope_id=0, key=f'{hosts[0].hostname}|{hosts[0].ip}|CVE-2026-99999', status='resolved')
    db.add(state); db.flush()
    db.add(VmFindingStateRef(state_id=state.id, hostname=hosts[0].hostname, ip=hosts[0].ip, cve_id='CVE-2026-99999'))
    db.commit()
    return asset, levels


def test_highest_open_vulnerability_wins_counts_unique_cves_and_matches_radar(db_session, client_as):
    asset, levels = risk_fixture(db_session)
    client = client_as({'assets': 'read', 'vm': 'read'})
    url = f'/api/assets/assets/{asset.id}/vulnerabilities'
    response = client.get(url)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['summary'] == {'total': 122, 'score': levels.critical, 'level': 'critical', 'critical': 2, 'high': 20, 'medium': 100, 'low': 0}
    assert len(data['items']) == 50 and data['items'][0]['level'] == 'critical'
    radar = db_session.execute(asset_open_risk_scores([asset.id], levels)).one()
    assert all(getattr(radar, key) == data['summary'][key] for key in ('score', 'total', 'critical', 'high'))
    filtered = client.get(url, params={'level': 'medium', 'limit': 10, 'offset': 90}).json()
    assert filtered['total'] == 100 and len(filtered['items']) == 10
    assert filtered['summary'] == data['summary']
    assert client.get(url, params={'q': '99999'}).json()['total'] == 0
    assert client.get(url, params={'level': 'invalid'}).status_code == 422
    assert client_as({'assets': 'read'}).get(url).status_code == 403
    assert client_as({'vm': 'read'}).get(url).status_code == 403


def test_no_coverage_is_not_a_clean_result_and_merged_assets_are_rejected(db_session, client_as):
    db = db_session
    a = Asset(name='unscanned'); db.add(a); db.flush()
    db.add(AssetObservation(asset_id=a.id, source='vm', source_key='unscanned|10.0.0.8', seen_at=NOW)); db.flush()
    assert vulnerability_report(db, a.id)['state'] == 'no_data'
    db.add(VmHostCoverage(source_key='unscanned|10.0.0.8', observed_at=NOW)); db.flush()
    view = vulnerability_report(db, a.id)
    assert view['state'] == 'available' and view['summary']['score'] is None and view['summary']['total'] == 0
    b = Asset(name='main'); db.add(b); db.flush(); a.merged_into = b.id; db.commit()
    client = client_as({'assets': 'read', 'vm': 'read'})
    assert client.get(f'/api/assets/assets/{a.id}/software/report').status_code == 404
    assert client.get(f'/api/assets/assets/{a.id}/vulnerabilities').status_code == 404


def test_effective_vm_thresholds_match_vm_despite_legacy_stored_settings(db_session):
    import json

    from api.db.models import AppSetting
    from api.modules.vm.services.settings import VM_KEY
    asset, _ = risk_fixture(db_session)
    row = db_session.get(AppSetting, VM_KEY)
    settings = load_settings(db_session).model_dump(mode='json')
    settings['weights']['levels'] = {'medium': 40, 'high': 70, 'critical': 95}
    if row is None:
        row = AppSetting(key=VM_KEY, value_json=json.dumps(settings)); db_session.add(row)
    else:
        row.value_json = json.dumps(settings)
    db_session.flush()
    result = vulnerability_report(db_session, asset.id)
    # VM normalizes legacy thresholds to the current model; Assets must do the same.
    assert load_settings(db_session).weights.levels.critical == 85
    assert result['summary']['level'] == 'critical'
    assert result['summary']['critical'] == 2 and result['summary']['high'] == 20
