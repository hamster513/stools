from api.modules.assets.models import Asset, AssetExternalDomain
from api.modules.radar import catalog as radar_catalog
from api.modules.radar.domain_router import domain_routes
from api.modules.radar.parser import parse_dump
from api.modules.vm.models import VmCve
from api.modules.vm.sbom_models import VmSbomConfirmedCve
from api.timeutil import utcnow
from tests.api.test_radar_paths import nginx


def test_domains_use_registry_source_location_and_terminal_vm(client_as, db_session, monkeypatch):
    _, edge = nginx(db_session, 'edge.example', """
        http {
          server { listen 443 ssl; server_name SHOP.example.;
            location /shop/ { proxy_pass http://app-proxy.example:8080/service/; }
            location /dynamic { proxy_pass http://$arg_host; }
            location /shared { proxy_pass http://shared.example; }
          }
          server { listen 443 ssl; server_name other.example; location / { proxy_pass http://other.example:9000; } }
        }
    """)
    nginx(db_session, 'app-proxy.example', """
        http {
          upstream apps { server app.example:9000; server app2.example:9001; server retired.example down; }
          server { listen 8080; server_name app-proxy.example;
            location /service/ { proxy_pass http://apps; }
            location /elsewhere/ { proxy_pass http://unrelated.example; }
          }
          server { listen 8080; server_name another.example;
            location /service/ { proxy_pass http://wrong-vhost.example; }
          }
        }
    """)
    nginx(db_session, 'not-a-source.example',
          'http { server { listen 80; server_name shop.example; location / { proxy_pass http://unrelated-source.example; } } }')
    asset = Asset(name='app', fqdn='app.example', ip='10.0.1.5')
    now = utcnow()
    db_session.add_all([asset, Asset(name='shared.example', ip='10.0.1.6'), Asset(name='shared.example', ip='10.0.1.7'),
                        AssetExternalDomain(name='shop.example', sources=[{'hostname': 'edge.example', 'snapshot_id': edge.id}],
                                            dns={}, checked_at=now, verified_at=now)])
    db_session.flush()
    for cve, risk in [('CVE-2026-9101', 98), ('CVE-2026-9102', 80)]:
        db_session.add(VmCve(cve_id=cve))
        db_session.flush()
        db_session.add(VmSbomConfirmedCve(asset_id=asset.id, cve_id=cve, risk=risk))
    db_session.commit()
    def reject_archive_read(_):
        raise AssertionError('Domain details should read saved parsed documents')

    monkeypatch.setattr(radar_catalog, 'snapshot_document', reject_archive_read)
    url = '/api/radar/domains/shop.example/applications'
    assert client_as({'assets': 'read'}).get(url).status_code == 403
    radar_only = client_as({'radar': 'read', 'vm': 'read'}).get(url)
    assert radar_only.status_code == 200
    assert radar_only.json()['paths']
    assert all(p.get('asset') is None and not p.get('asset_ambiguous') for p in radar_only.json()['paths'])
    limited = client_as({'assets': 'read', 'radar': 'read'}).get(url)
    assert limited.status_code == 200
    paths = limited.json()['paths']
    assert {p['address'] for p in paths} == {'app.example', 'app2.example', 'shared.example', None}
    app = next(p for p in paths if p['address'] == 'app.example')
    assert app['port'] == 9000 and app['asset']['id'] == asset.id and 'vm_high' not in app['asset']
    assert [s['location'] for s in app['steps']] == ['/shop/', '/service/']
    shared = next(p for p in paths if p['address'] == 'shared.example')
    assert shared['asset_ambiguous'] and shared['asset'] is None
    assert next(p for p in paths if p['address'] is None)['status'] == 'unknown'
    full = client_as({'assets': 'read', 'radar': 'read', 'vm': 'read'}).get(url).json()
    risk = next(p['asset'] for p in full['paths'] if p['address'] == 'app.example')
    assert (risk['vm_level'], risk['vm_critical'], risk['vm_high']) == ('critical', 1, 1)


def test_stale_sources_cycles_and_distinct_virtual_servers():
    doc = parse_dump('edge.example.conf', """http {
        server { listen 80; server_name public.example; location / { proxy_pass http://127.0.0.1:81; } }
        server { listen 81; server_name one.example; location / { proxy_pass http://127.0.0.1:80; } }
        server { listen 81; server_name two.example; location / { return 200; } }
    }""")
    server = {'snapshot_id': 4, 'hostname': 'edge.example', 'sites': doc['servers'], 'addresses': []}
    stale = {'hostname': server['hostname'], 'snapshot_id': 3}
    source = {'hostname': server['hostname'], 'snapshot_id': 4}
    result = domain_routes('public.example', [source, stale], [server])
    assert result['missing_sources'] == [stale]
    assert {p['status'] for p in result['paths']} == {'cycle', 'local'}
    assert all(p['ambiguous'] for p in result['paths'])
    assert domain_routes('unknown.example', [source], [server])['paths'] == []
