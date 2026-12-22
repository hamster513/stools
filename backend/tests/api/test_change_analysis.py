import datetime as dt
import hashlib
import time

from api.modules.assets.models import Asset
from api.modules.radar.models import NettraceDevice, NettraceSnapshot, RadarServer, RadarSnapshot
from api.modules.radar.parser import parse_dump

BASE = dt.datetime(2026, 1, 10, 10, tzinfo=dt.UTC)


def instant(hour):
    return BASE + dt.timedelta(hours=hour)


def body(*members):
    upstream = ' '.join(f'server {name}:{port};' for name, port in members)
    return ('http { upstream pool { ' + upstream + ' } '
            'server { listen 443 ssl; server_name public.example; location /x/ { proxy_pass http://pool; } } }')


def snapshot(db, server, hour, config):
    filename = f'{server.hostname}.conf'
    snap = RadarSnapshot(server_id=server.id, imported_at=instant(hour), sha256=hashlib.sha256(config.encode()).hexdigest(),
                         filename=filename, document=parse_dump(filename, config), original_encrypted='')
    db.add(snap)
    db.commit()
    return snap.id


def request(client, start, end, **filters):
    params = {'since': instant(start).isoformat(), 'until': instant(end).isoformat(), **filters}
    return client.get('/api/change-analysis', params=params)


def ready(client, start, end, **filters):
    deadline = time.monotonic() + 15
    while True:
        response = request(client, start, end, **filters)
        assert response.status_code == 200, response.text[:400]
        page = response.json()
        if not any(s['pending'] for s in page['coverage']):
            assert not any(s['errors'] for s in page['coverage']), page['coverage']
            return page
        assert time.monotonic() < deadline, page['coverage']
        time.sleep(0.05)


def edges(page):
    return [(i['previous']['id'], i['current']['id']) for i in page['items']]


def test_index_handles_late_import_duplicate_gap_and_half_open_period(client_as, db_session):
    server = RadarServer(hostname='edge.example')
    db_session.add(server)
    db_session.flush()
    a = snapshot(db_session, server, 0, body(('app.example', 81)))
    reader = client_as({'radar': 'read'})
    first = ready(reader, -1, 8, source='nginx')
    assert first['items'] == [] and first['coverage'][0]['baseline_only'] == 1
    c = snapshot(db_session, server, 2, body(('app.example', 83)))
    page = ready(reader, 2, 3, source='nginx')
    assert edges(page) == [(a, c)]
    event = page['items'][0]
    assert event['before']['варианты'] != event['after']['варианты'] and event['hosts'] == []
    assert dt.datetime.fromisoformat(event['current']['at']) == instant(2)
    for ref, expected in [(event['previous'], a), (event['current'], c)]:
        assert ref['href'] == f'/radar/nginx/{expected}'
        evidence = reader.get(f'/api/radar/nginx/snapshots/{expected}')
        assert evidence.status_code == 200 and evidence.json()['id'] == ref['id']

    # Both neighbours of a late import replace the already-indexed edge.
    b = snapshot(db_session, server, 1, body(('app.example', 82)))
    assert edges(ready(reader, 1, 3, source='nginx')) == [(b, c), (a, b)]
    assert edges(ready(reader, 1, 2, source='nginx')) == [(a, b)]
    assert edges(ready(reader, 0, 1, source='nginx')) == []
    snapshot(db_session, server, 3, body(('app.example', 83)))
    assert ready(reader, 3, 4, source='nginx')['items'] == []

    snapshot(db_session, server, 4, 'http { include /unavailable.conf; }')
    d = snapshot(db_session, server, 5, body(('app.example', 85)))
    e = snapshot(db_session, server, 6, body(('app.example', 86)))
    gap = ready(reader, 4, 7, source='nginx')
    assert edges(gap) == [(d, e)]
    assert gap['coverage'][0]['partial'] == 2


def test_legacy_nginx_cache_rebuilt_from_witnessed_values(client_as, db_session, app_settings):
    from contextlib import closing

    from api.platform.change_analysis import index

    server = RadarServer(hostname='edge.example')
    db_session.add(server)
    db_session.flush()
    a = snapshot(db_session, server, 0, body(('app.example', 81), ('retired.example', 99)))
    stored = db_session.get(RadarSnapshot, a)
    stored.document = {k: v for k, v in stored.document.items()
                       if k not in ('wallarm', 'streams', 'http_contexts', 'parser_version')}
    db_session.commit()
    b = snapshot(db_session, server, 1, body(('app.example', 82), ('new.example', 99)))
    scopes = index.manifest(db_session, app_settings.data_dir, ['nginx'])
    refs = scopes['nginx', server.id]
    stale = hashlib.sha256(repr(tuple(refs)).encode()).hexdigest()
    with closing(index.connect(app_settings.data_dir)) as cache, cache:
        cache.execute("INSERT INTO pair VALUES (?,?,?,'',0)", (stale, 'nginx', 'ready'))
    reader = client_as({'radar': 'read'})
    page = ready(reader, 0, 2, source='nginx')
    assert edges(page) == [(a, b)]
    item = page['items'][0]
    assert item['before'] == {'адрес': 'app.example', 'протокол': 'http', 'порт': 81}
    assert item['after'] == {**item['before'], 'порт': 82}
    assert page['coverage'][0]['partial'] == 1
    deadline = time.monotonic() + 5
    with closing(index.connect(app_settings.data_dir)) as cache:
        while cache.execute('SELECT count(*) FROM pair WHERE key=?', (stale,)).fetchone()[0]:
            assert time.monotonic() < deadline
            time.sleep(0.03)


def test_dossier_uses_unique_source_identity_and_respects_module_rights(client_as, db_session):
    edge = RadarServer(hostname='edge.example')
    alpha = Asset(name='app', fqdn='app.dept-a.example', ip='10.1.1.10')
    beta = Asset(name='app', fqdn='app.dept-b.example', ip='10.1.1.11')
    db_session.add_all([edge, alpha, beta])
    db_session.flush()
    snapshot(db_session, edge, 0, body((alpha.fqdn, 81), (beta.fqdn, 81)))
    snapshot(db_session, edge, 1, body((alpha.fqdn, 82), (beta.fqdn, 83)))

    analyst = client_as({'radar': 'read', 'assets': 'read'})
    page = ready(analyst, 0, 2)
    assert set(page['available']) == {'nginx', 'nettrace', 'external_domains'}
    assert len(page['items']) == 2
    for asset in (alpha, beta):
        mine = ready(analyst, 0, 2, host_id=asset.id)['items']
        assert len(mine) == 1 and mine[0]['hosts'] == [{'id': asset.id, 'name': asset.fqdn, 'by_ip': False}]
        assert mine[0]['after']['адрес'] == asset.fqdn
        assert mine[0] in page['items']
    assert request(analyst, 0, 2, source='ksc').status_code == 403

    radar_only = client_as({'radar': 'read'})
    assert all(not row['hosts'] for row in ready(radar_only, 0, 2)['items'])
    assert request(radar_only, 0, 2, host_id=alpha.id).status_code == 403
    assets_only = client_as({'assets': 'read'})
    assert request(assets_only, 0, 2).status_code == 403
    ad_only = client_as({'ad': 'read'})
    assert request(ad_only, 0, 2, source='nginx').status_code == 403
    assert ready(ad_only, 0, 2)['items'] == []

    # A shared FQDN in Assets can no longer identify either host for this event.
    db_session.add(Asset(name='duplicate', fqdn=alpha.fqdn))
    db_session.commit()
    assert ready(analyst, 0, 2, host_id=alpha.id)['items'] == []


def test_nettrace_source_host_ip_and_gaps_are_device_scoped(client_as, db_session):
    host = Asset(name='db', fqdn='db.example', ip='10.1.0.7')
    db_session.add(host)
    db_session.flush()

    def save(hour, main_ports, secondary_status):
        set_id = f'set-{hour:016x}'
        devices = [{'device': {'id': d}, 'policy_snapshot': {'id': f'policy-{hour}'},
                    'topology_snapshot': None} for d in ('main', 'secondary')]
        snap = NettraceSnapshot(generation=4, collected_at=instant(hour), snapshot_set_id=set_id,
                                snapshot_set={'id': set_id, 'devices': devices}, device_count=2)
        db_session.add(snap)
        db_session.flush()
        for device, ports, status in [('main', main_ports, 'ok'), ('secondary', '22', secondary_status)]:
            if status == 'missing':
                continue
            pubs = [{'external': '203.0.113.7', 'internal': host.ip if device == 'main' else '10.1.0.9',
                     'kind': 'static', 'ports': ports, 'protocol': 'tcp'}] if ports and status == 'ok' else []
            db_session.add(NettraceDevice(snapshot_id=snap.id, device_id=device, name=device,
                                          document={'device': {'id': device}, 'publications': pubs,
                                                    'publications_meta': {'snapshot': {'id': f'policy-{hour}'},
                                                                          'total': len(pubs), 'status': status}}))
        db_session.commit()
        return snap.id

    a = save(0, '80', 'ok')
    b = save(1, '443', 'no_topology')
    c = save(2, None, 'missing')
    reader = client_as({'radar': 'read', 'assets': 'read'})
    page = ready(reader, 1, 3, source='nettrace', host_id=host.id)
    assert edges(page) == [(b, c), (a, b)]
    assert page['coverage'][0]['partial'] == 2
    assert page['items'][0]['after'] is None
    assert all(row['label'] == 'main' and row['hosts'] == [
        {'id': host.id, 'name': host.fqdn, 'by_ip': True}] for row in page['items'])

    # Open each side by its own snapshot and stable device, even while the integration is offline.
    changed = page['items'][1]
    for ref, sid, ports in [(changed['previous'], a, '80'), (changed['current'], b, '443')]:
        assert ref['href'] == f'/radar/nettrace/snapshots/{sid}/devices/main'
        saved_url = '/api' + ref['href']
        response = reader.get(saved_url)
        assert response.status_code == 200
        state = response.json()
        assert (state['snapshot_id'], state['device_id'], state['total']) == (sid, 'main', 1)
        assert state['items'][0]['ports'] == ports and state['status'] == 'ok'
        assert reader.get(saved_url, params={'offset': 1}).json()['items'] == []
    assert reader.get(f'/api/radar/nettrace/snapshots/{c}/devices/secondary').status_code == 404
    assert reader.get(f'/api/radar/nettrace/snapshots/{b}/devices/secondary').json()['status'] == 'no_topology'
    unavailable = client_as({'assets': 'read'})
    assert unavailable.get('/api' + changed['previous']['href']).status_code == 403
    db_session.add(Asset(name='other-db', fqdn='other-db.example', ip=host.ip))
    db_session.commit()
    assert ready(reader, 1, 3, source='nettrace', host_id=host.id)['items'] == []
