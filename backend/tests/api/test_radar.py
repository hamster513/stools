from sqlalchemy import select

from api.modules.radar.models import RadarSnapshot

CONFIG = b'http { server { listen 443 ssl; server_name demo.example; location / { proxy_pass http://localhost:8080; } } }'


def upload(client, endpoint='import', data=CONFIG, name='edge.example.conf'):
    return client.post('/api/radar/nginx/' + endpoint, files=[('files', (name, data, 'text/plain'))])


def test_radar_preview_save_history_encryption(client_as, db_session):
    client = client_as({'radar': 'write'})
    preview = upload(client, 'preview')
    assert preview.status_code == 200
    assert preview.json()['items'][0]['document']['hostname'] == 'edge.example'
    assert client.get('/api/radar/nginx/servers').json()['total'] == 0
    first = upload(client).json()['items'][0]
    assert first['unchanged'] is False
    assert upload(client).json()['items'][0]['unchanged'] is True
    changed = upload(client, data=CONFIG.replace(b'8080', b'8081')).json()['items'][0]
    assert changed['id'] != first['id']
    assert len(client.get(f'/api/radar/nginx/servers/{first["server_id"]}/snapshots').json()['items']) == 2
    detail = client.get(f'/api/radar/nginx/snapshots/{first["id"]}').json()
    assert detail['document']['servers'][0]['routes'][1]['targets'][0]['port'] == 8080
    assert 'original_encrypted' not in detail
    row = db_session.scalar(select(RadarSnapshot).where(RadarSnapshot.id == first['id']).limit(1))
    assert row.original_encrypted.startswith('enc:v1:')
    assert client.get('/api/radar/nginx/servers?q=demo.example').json()['total'] == 1
    assert client.get('/api/radar/nginx/servers?q=absent').json()['total'] == 0


def test_radar_snapshot_without_original_supports_history_detail_and_import(client_as, db_session):
    client = client_as({'radar': 'write'})
    first = upload(client).json()['items'][0]
    snapshot = db_session.get(RadarSnapshot, first['id'])
    snapshot.original_encrypted = snapshot.sha256 = ''
    db_session.commit()

    history_url = f'/api/radar/nginx/servers/{first["server_id"]}/snapshots'
    history = client.get(history_url).json()['items']
    assert [(item['id'], item['sha256']) for item in history] == [(first['id'], '')]
    detail = client.get(f'/api/radar/nginx/snapshots/{first["id"]}').json()
    assert detail['server_id'] == first['server_id']
    assert detail['document']['servers'][0]['routes'][1]['targets'][0]['port'] == 8080

    fresh = upload(client).json()['items'][0]
    assert fresh['unchanged'] is False and fresh['id'] != first['id']
    assert upload(client).json()['items'][0]['unchanged'] is True
    assert [item['id'] for item in client.get(history_url).json()['items']] == [fresh['id'], first['id']]


def test_wallarm_on_old_snapshot_read_and_same_file_reimport(client_as, db_session):
    client = client_as({'radar': 'write'})
    data = b'\xef\xbb\xbfload_module modules/ngx_http_wnode_module.so; http { wallarm_mode block; server { } }'
    first = upload(client, data=data).json()['items'][0]
    snapshot = db_session.get(RadarSnapshot, first['id'])
    stored = {key: value for key, value in snapshot.document.items() if key not in ('http_contexts', 'wallarm')}
    snapshot.document = {**stored, 'parser_version': 1}
    db_session.commit()
    view = f'/api/radar/nginx/snapshots/{snapshot.id}'
    reader = client_as({'radar': 'read'})
    assert reader.get(view).json()['document']['wallarm']['modules']
    assert db_session.get(RadarSnapshot, first['id']).document['parser_version'] == 1
    original = snapshot.original_encrypted
    snapshot.original_encrypted = ''
    db_session.commit()
    assert 'wallarm' not in reader.get(view).json()['document']
    snapshot.original_encrypted = original
    db_session.commit()
    saved = upload(client, data=data).json()['items'][0]
    assert saved['unchanged'] and saved['id'] == first['id']
    db_session.expire_all()
    assert db_session.get(RadarSnapshot, first['id']).document['wallarm']['modules']


def test_radar_bad_batch_is_atomic_and_preserves_previous(client_as):
    client = client_as({'radar': 'write'})
    old = upload(client).json()['items'][0]
    files = [('files', ('new.conf', CONFIG, 'text/plain')), ('files', ('bad.conf', b'http {', 'text/plain'))]
    preview = client.post('/api/radar/nginx/preview', files=files).json()['items']
    assert preview[0]['error'] is None and preview[1]['error']
    assert client.post('/api/radar/nginx/import', files=files).status_code == 422
    latest = client.get('/api/radar/nginx/servers').json()
    assert latest['total'] == 1 and latest['items'][0]['id'] == old['id']


def test_radar_rights(client_as):
    denied = client_as({})
    assert denied.get('/api/radar/nginx/servers').status_code == 403
    assert upload(denied, 'preview').status_code == 403
    reader = client_as({'radar': 'read'})
    assert reader.get('/api/radar/nginx/servers').status_code == 200
    assert upload(reader).status_code == 403
    assert upload(reader, 'preview').status_code == 403
    assert reader.get('/api/radar/nginx/snapshots/9999999').status_code == 404


def test_radar_limits_and_no_secret_echo(client_as):
    client = client_as({'radar': 'write'})
    data = b'http { server { proxy_set_header Authorization "Bearer private-value"; location / { proxy_pass http://u:pw@backend:80/a?key=private-value; } } }'
    response = upload(client, 'preview', data=data)
    assert response.status_code == 200
    assert 'private-value' not in response.text and 'u:pw' not in response.text
    assert upload(client, 'preview', data=b'x'*(2*1024*1024+1)).json()['items'][0]['error']
    files = [('files', ('a.conf', CONFIG, 'text/plain'))]*33
    assert client.post('/api/radar/nginx/preview', files=files).status_code == 422

def test_stream_only_snapshot_preview_import_and_search(client_as):
    client = client_as({'radar': 'write'})
    data = b'stream { upstream pool { server node.example:5514; } server { listen 514 udp; proxy_pass pool; } }'
    preview = upload(client, 'preview', data=data).json()['items'][0]
    assert not preview['error'] and len(preview['document']['streams']) == 1
    saved = upload(client, data=data).json()['items'][0]
    assert saved['listen'] == ['514 udp'] and saved['routes'] == 1 and saved['virtual_servers'] == 0
    result = client.get('/api/radar/nginx/servers?q=node.example').json()
    assert [item['id'] for item in result['items']] == [saved['id']]
    doc = client.get(f'/api/radar/nginx/snapshots/{saved["id"]}').json()['document']
    assert doc['streams'][0]['targets'][0]['port'] == 5514


def test_snapshot_original_permissions_integrity_and_versions(client_as, db_session):
    writer = client_as({'radar': 'write'})
    source = '# проверка\r\n' + CONFIG.decode() + '\n# fixture-marker'
    first = upload(writer, data=source.encode('utf-8-sig')).json()['items'][0]['id']
    second = upload(writer, data=CONFIG).json()['items'][0]['id']
    url = f'/api/radar/nginx/snapshots/{first}/original'
    for client in (writer, client_as({'radar': 'admin'})):
        response = client.get(url)
        assert response.status_code == 200 and response.json()['text'] == source
        assert 'no-store' in response.headers['cache-control']
    reader = client_as({'radar': 'read'})
    assert reader.get(url).status_code == 403
    assert 'fixture-marker' not in reader.get(f'/api/radar/nginx/snapshots/{first}').text
    assert writer.get(f'/api/radar/nginx/snapshots/{second}/original').json()['text'] == CONFIG.decode()
    row = db_session.get(RadarSnapshot, first)
    for field in ('sha256', 'original_encrypted'):
        original_value = getattr(row, field)
        setattr(row, field, '')
        db_session.commit()
        failed = writer.get(url)
        assert failed.status_code == 409 and 'fixture-marker' not in failed.text
        setattr(row, field, original_value)
