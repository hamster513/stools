import json
from datetime import timedelta

from sqlalchemy import select

from api.modules.assets.models import (
    Asset,
    AssetExternalDomain,
    AssetExternalDomainIp,
    AssetObservation,
)
from api.modules.radar.application_changes import recent_changes
from api.modules.radar.application_service import refresh
from api.modules.radar.application_signals import collect_signals
from api.modules.radar.application_views import Portfolio
from api.modules.radar.firewall_store import save_firewall
from api.modules.radar.models import (
    RadarAddressBinding,
    RadarApplication,
    RadarDomainObservation,
    RadarIssue,
)
from api.modules.vm.models import VmCve
from api.modules.vm.sbom_models import HostSbomScan, VmPackageHost, VmSbomConfirmedCve
from api.timeutil import utcnow
from tests.api import test_radar_paths as paths
from tests.api.test_external_domain_changes import HOME, HOST, instant, scan
from tests.assets import test_external_collection as collection

inventory = paths.inventory
scope = collection.scope


def _domain(db, name, snapshot):
    now = utcnow()
    domain = AssetExternalDomain(name=name, dns={}, sources=[
        {'hostname': 'edge.example', 'snapshot_id': snapshot.id}], checked_at=now, verified_at=now)
    db.add(domain)
    db.flush()
    return domain


def test_routes_merge_evidence_without_losing_source_permissions(db_session, inventory):
    db = db_session
    server, snap, _, _, device, _ = inventory
    db.add(RadarAddressBinding(server_id=server.id, addresses=['10.0.0.5']))
    domain = _domain(db, 'app.example', snap)
    db.add(AssetExternalDomainIp(domain=domain.name, address='203.0.113.5'))
    asset = Asset(name='inside', fqdn='inside.example', os='Linux')
    db.add_all([asset, VmCve(cve_id='CVE-2025-0001')])
    db.flush()
    now = utcnow()
    for source in ('vm', 'ad', 'ksc'):
        db.add(AssetObservation(asset_id=asset.id, source=source, source_key='inside', seen_at=now))
    db.add_all([VmSbomConfirmedCve(asset_id=asset.id, cve_id='CVE-2025-0001', risk=99),
                HostSbomScan(asset_id=asset.id, status='ready', scan_at=now, requested_at=now,
                             target='same', prepared_target='same', components=1),
                VmPackageHost(kind='unix', hostname='inside', ip='', os_name='Linux', changed_at=now,
                              source_key='inside', packages=[{'name': 'jquery', 'version': '2.0.0'}])])
    save_firewall(db, device, {}, [{'status': 'all'}])
    db.commit()
    technologies = {domain.name: [{'name': 'jQuery', 'port': 443, 'path': '/', 'version': '3.0.0'},
                                  {'name': 'Other', 'port': 8080, 'path': '/', 'version': '1.0.0'}]}
    item = collect_signals(db, [domain.name], technologies)[domain.name]
    assert 'token' not in json.dumps(item)
    assert item['history']['dns'] == ['203.0.113.5']
    assert len(item['history']['publications']) == 1
    route, = item['routes']
    assert (route['port'], route['path'], route['address']) == (443, '/', 'inside.example')
    assert '9000' in item['history']['routes'][0]
    evidence = {f.get('check'): f for f in route['facts']}
    assert '10.0.0.5' in evidence['nat']['value']
    assert evidence['assets']['requires'] == ['assets']
    for source in ('vm', 'ksc', 'ad'):
        assert evidence[source]['requires'] == ['assets', source]
    issues = {i['code']: i for i in route['issues']}
    assert issues.keys() == {'vm_critical', 'version_mismatch'}
    assert issues['vm_critical']['requires'] == ['assets', 'vm']
    assert issues['version_mismatch']['requires'] == ['assets', 'vm', 'ksc']
    assert '2.0.0' in issues['version_mismatch']['detail']
    device.document = {**device.document, 'rules': [{'id': 'r1', 'service': 'custom service'}]}
    db.flush()
    uncertain = collect_signals(db, [domain.name], technologies)[domain.name]
    assert not any(f.get('check') == 'nat' for f in uncertain['routes'][0]['facts'])
    domain.partial = True
    db.flush()
    revised = collect_signals(db, [domain.name], technologies)[domain.name]
    assert revised['history']['dns'] is None and revised['history']['publications'] is None


def test_observations_keep_tls_and_tools_at_their_actual_host(db_session, scope):
    bundle, writer = scope
    now = utcnow()
    sites = [collection.site(proto + '://web.example.org/') for proto in ('https', 'http')]
    sites[0]['tls']['certificate']['not_after_utc'] = (now - timedelta(days=2)).isoformat()
    assert collection.upload(writer, *collection.result(bundle, sites)).status_code == 200
    domain = 'web.example.org'
    row = collect_signals(db_session, [domain], {})[domain]
    assert row['scan_state'] == 'complete' and len(row['scanner']) == 64
    assert row['history']['routes'] is None
    assert 'tls_expired' in {x['code'] for x in row['issues']}
    assert '<script>' not in json.dumps(row)


def test_inherited_wallarm_and_ambiguous_asset_do_not_leak_closed_modules(db_session):
    _, snap = paths.nginx(db_session, 'edge.example', '''http {
        wallarm_mode monitoring;
        server { listen 8443 ssl; server_name portal.example;
            location /private/ { wallarm_mode off; proxy_pass http://inside.example; }
            location / { proxy_pass http://shared.example; }
        }
    }''')
    domain = _domain(db_session, 'portal.example', snap)
    db_session.add_all([Asset(name='shared.example'), Asset(name='shared.example')])
    db_session.commit()
    result = collect_signals(db_session, [domain.name], {})[domain.name]
    routes = {route['path']: route for route in result['routes']}
    assert any(i['code'] == 'waf_off' for i in routes['/private/']['issues'])
    assert any(f['value'] == 'monitoring' for f in routes['/']['facts'])
    assert [i['code'] for i in routes['/']['issues']] == ['asset_ambiguous']
    assert not any('vm' in i.get('requires', []) for i in routes['/']['facts'])


def _app(name, domain, prefix='/'):
    return RadarApplication(updated_by='tester', data={
        'name': name, 'criticality': 'medium', 'owner': 'Product team', 'department': 'IT',
        'infrastructure_owner': 'Platform',
        'bindings': [{'domain': domain, 'port': 443, 'path': prefix}],
    })


def test_refresh_is_idempotent_and_filters_route_evidence_before_scoring(db_session, inventory):
    db = db_session
    _, snap, _, _, device, _ = inventory
    domain = _domain(db, 'app.example', snap)
    address = AssetExternalDomainIp(domain=domain.name, address='203.0.113.5')
    service = _app('Portal', domain.name)
    asset = Asset(name='internal-only', fqdn='inside.example')
    db.add_all([service, asset, address, VmCve(cve_id='CVE-2025-0002')])
    db.flush()
    db.add_all([VmSbomConfirmedCve(asset_id=asset.id, cve_id='CVE-2025-0002', risk=99),
                AssetObservation(asset_id=asset.id, source='vm', source_key='inside', seen_at=utcnow()),
                AssetObservation(asset_id=asset.id, source='ad', source_key='inside', seen_at=utcnow())])
    save_firewall(db, device, {}, [{'status': 'blocked'}])
    db.commit()
    status = refresh(db)
    assert status['applications'] == status['domains'] == 1
    keys = set(db.scalars(select(RadarIssue.key)))
    assert keys and refresh(db) == status and set(db.scalars(select(RadarIssue.key))) == keys
    assert sorted(db.scalars(select(RadarDomainObservation.kind))) == ['dns', 'publications', 'routes']
    for allowed in ({'radar': 'read'}, {'radar': 'read', 'vm': 'read'}, {'radar': 'read', 'assets': 'read'}):
        limited = Portfolio(db, allowed)
        details = limited.detail(app_id=service.id)
        assert details['risk'] is None
        route, = details['domains'][0]['routes']
        sources = {f['source'] for f in route['facts']}
        assert not sources & {'VM', 'SBOM', 'AD', 'KSC'}
        assert ('Assets' in sources) == ('assets' in allowed)
        assert not any(i['source'] in ('VM', 'SBOM') for i in limited.issues)
    allowed = {'radar': 'read', 'assets': 'read', 'vm': 'read', 'ad': 'read'}
    details = Portfolio(db, allowed).detail(app_id=service.id)
    assert details['risk'] == 'critical'
    assert any(i['code'] == 'vm_critical' for i in details['issues'])
    assert {f['source'] for f in details['domains'][0]['routes'][0]['facts']} >= {'VM', 'Assets', 'AD'}
    assert not any(i['source'] == 'SBOM' for i in details['issues'])
    with_ksc = Portfolio(db, {**allowed, 'ksc': 'read'}).detail(app_id=service.id)
    assert any(i['code'] == 'sbom_missing' for i in with_ksc['issues'])
    domain.partial = True
    db.delete(address)
    db.commit()
    refresh(db)
    assert sorted(db.scalars(select(RadarDomainObservation.kind))) == ['dns', 'publications', 'routes']
    assert db.get(RadarApplication, service.id).data['owner'] == 'Product team'


def test_refresh_separates_applications_on_one_domain_by_location(db_session):
    db = db_session
    _, snap = paths.nginx(db, 'edge.example', '''http {
        server { listen 443 ssl; server_name portal.example;
            location /api/ { proxy_pass http://backend.example; }
            location / { proxy_pass http://frontend.example; }
        }
    }''')
    domain = _domain(db, 'portal.example', snap)
    portal = _app('Portal', domain.name)
    api = _app('Service', domain.name, '/api')
    db.add_all([portal, api])
    db.commit()
    assert refresh(db)['applications'] == 2
    portfolio = Portfolio(db, {'radar': 'read'})
    front, = portfolio.detail(app_id=portal.id)['domains'][0]['routes']
    back, = portfolio.detail(app_id=api.id)['domains'][0]['routes']
    assert front['address'] == 'frontend.example'
    assert back['address'] == 'backend.example'


def test_http_changes_include_pre_window_baseline_and_exclude_duplicate_timestamps(db_session):
    db = db_session
    other = 'elsewhere.example.org'
    page = collection.site(HOME)
    scan(db, 0, page)
    assert recent_changes(db, [HOST], instant(0)) == {}
    changed = collection.site(HOME)
    changed['technologies'] = [{'name': 'nginx', 'version': '2.0.0'}]
    scan(db, 3, changed, collection.site('http://' + HOST + '/'), collection.site('https://' + other + '/'))
    scan(db, 4, changed)
    assert recent_changes(db, [HOST, other], instant(3)) == {HOST: instant(3)}
    assert recent_changes(db, [HOST], instant(4)) == {}
    scan(db, 3, page)
    assert recent_changes(db, [HOST, other], instant(3)) == {}
    scan(db, 5, page)
    assert recent_changes(db, [HOST], instant(3)) == {HOST: instant(5)}


def test_refresh_week_metric_reads_existing_scans_without_refreshing_sites(db_session):
    db = db_session
    h = (utcnow() - instant(0)) // timedelta(hours=1)
    scan(db, h - 24 * 10, collection.site(HOME))
    changed = collection.site(HOME)
    changed['technologies'] = [{'name': 'nginx', 'version': '2.0.0'}]
    scan(db, h - 1, changed)
    scan(db, h, changed)
    refresh(db)
    read = Portfolio(db, {'radar': 'read'})
    weekly = next(v for v in read.summary()['metrics'] if v['filter'] == 'week')
    assert weekly['count'] == 1
    assert read.matches('domains', {'domain': HOST}, 'week')
