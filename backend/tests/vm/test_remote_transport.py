"""Offline contract checks. The upstream is deliberately controlled by the test."""
import base64
import datetime as dt
import hashlib
import json

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@pytest.fixture
def mirror(db_session, monkeypatch):
    from api.modules.vm.services import remote_transport as rt
    from api.settings import get_settings

    monkeypatch.setattr(get_settings(), 'session_secret', 'test-session-secret' * 3)
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    now = dt.datetime.now(dt.UTC)
    content = b'valid package'
    info = {'sha256': hashlib.sha256(content).hexdigest(), 'filename': 'news-full.zip', 'size': len(content),
            'created_at': now.isoformat(), 'mode': 'full', 'base': None, 'target': None}
    catalog = {'version': 1, 'sequence': 10, 'created_at': now.isoformat(),
               'expires_at': (now + dt.timedelta(hours=1)).isoformat(), 'datasets': {'news': [info]}}
    calls = []
    config = {'mode': 'server', 'url': 'https://updates.example:8443', 'token': 'a' * 43, 'public_key': pub.decode()}
    state = {'catalog': catalog, 'key': key, 'package': content, 'config': config, 'calls': calls}
    def serve(request):
        calls.append(request)
        assert request.url.host == 'updates.example'
        assert request.headers['authorization'] == 'Bearer ' + 'a' * 43
        if state.get('rejected'):
            return httpx.Response(401)
        if request.url.path == '/v1/catalog':
            raw = json.dumps(catalog).encode()
            return httpx.Response(200, json={'payload': base64.b64encode(raw).decode(),
                'signature': base64.b64encode(state['key'].sign(raw)).decode()},
                headers={'X-Key-Expires-At': (now + dt.timedelta(days=30)).isoformat()})
        assert request.url.path == '/v1/packages/' + info['sha256']
        if state.get("cut"):
            offset = 256 * 1024
            if 'range' not in request.headers:
                return httpx.Response(200, content=state['package'][:offset])
            assert request.headers['range'] == f'bytes={offset}-'
            size = len(state['package'])
            return httpx.Response(206, content=state['package'][offset:],
                                  headers={'Content-Range': f'bytes {offset}-{size - 1}/{size}'})
        return httpx.Response(200, content=state['package'])
    original = httpx.Client
    monkeypatch.setattr(rt.httpx, 'Client', lambda **kwargs: original(transport=httpx.MockTransport(serve), **kwargs))
    return state


def test_disjoint_keys_not_exposed_and_updates_verified(mirror, auth_client, db_session):
    from api.modules.vm.services.remote_settings import load_remote_settings
    from api.modules.vm.services.remote_transport import RemoteClient
    path = '/api/settings/updates'
    r = auth_client.put(path, json=mirror['config'])
    assert r.status_code == 200 and r.json()['token_set']
    assert mirror['config']['token'] not in r.text + auth_client.get(path).text
    assert load_remote_settings(db_session).token.startswith('enc:')
    with RemoteClient(db_session) as client:
        entry = client.entries('news')[-1]
        package = client.download(entry)
        assert package.read_bytes() == mirror['package']
        client.mark_applied('news', entry)
        assert client.is_applied('news', entry)
    assert not package.exists()
    mirror['package'] = b'wrong package'
    with RemoteClient(db_session) as client, pytest.raises(ValueError):
        client.download(client.entries('news')[-1])
    mirror['catalog']['sequence'] -= 1
    with pytest.raises(ValueError), RemoteClient(db_session):
        pass


@pytest.mark.parametrize('bad', ['signer', 'expiry', 'path'])
def test_untrusted_catalog_is_never_used(mirror, auth_client, bad):
    if bad == 'signer':
        mirror['key'] = Ed25519PrivateKey.generate()
    elif bad == 'expiry':
        mirror['catalog']['expires_at'] = '2020-01-01T00:00:00Z'
    else:
        mirror['catalog']['datasets']['news'][0]['filename'] = '../leak'
    response = auth_client.put('/api/settings/updates', json=mirror['config'])
    assert response.status_code == 422 and mirror['config']['token'] not in response.text
    assert auth_client.get('/api/settings/updates').json()['mode'] == 'direct'
    assert len(mirror['calls']) == 1


def test_rotated_address_and_file_mode_do_not_send_key(mirror, auth_client):
    path = '/api/settings/updates'
    assert auth_client.put(path, json=mirror['config']).status_code == 200
    changed = {**mirror['config'], 'url': 'https://other.example', 'token': ''}
    assert auth_client.post(path + '/test', json=changed).status_code == 422
    assert auth_client.put(path, json={'mode': 'files'}).status_code == 200
    assert auth_client.post('/api/vm/trends/sync').status_code == 409
    assert len(mirror['calls']) == 1


def test_failed_auth_pauses_automatic_connections(mirror, auth_client, db_session):
    from api.modules.vm.services.remote_transport import RemoteClient

    assert auth_client.put('/api/settings/updates', json=mirror['config']).status_code == 200
    mirror['rejected'] = True
    for _ in range(2):
        with pytest.raises(ValueError, match="Ключ не принят"), RemoteClient(db_session):
            pass
    assert len(mirror['calls']) == 2


def test_partial_download_resumes_by_verified_digest(mirror, auth_client, db_session):
    from api.modules.vm.services.remote_transport import RemoteClient

    content = mirror['package'] = b'valid' * 100000
    mirror['cut'] = True
    mirror['catalog']['datasets']['news'][0].update(size=len(content), sha256=hashlib.sha256(content).hexdigest())
    assert auth_client.put('/api/settings/updates', json=mirror['config']).status_code == 200
    with RemoteClient(db_session) as client:
        assert client.download(client.entries('news')[-1]).read_bytes() == content
    assert len(mirror['calls']) == 4


def test_secrets_are_not_persisted_in_public_pem_fields(mirror, auth_client):
    path = '/api/settings/updates'
    payload = dict(mirror['config'])
    payload['public_key'] += "-----BEGIN PRIVATE KEY-----"
    r = auth_client.put(path, json=payload)
    assert r.status_code == 422 and not mirror['calls']
    assert payload['token'] not in r.text and "PRIVATE KEY" not in auth_client.get(path).text
