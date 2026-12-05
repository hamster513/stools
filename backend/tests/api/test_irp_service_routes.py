"""The v1.1 methods reuse the service boundary, never a browser session."""
import pytest

from api.main import app

PREFIX = '/api/integrations/irp/v1'
CASES = [
    ('asset-owners', {'hosts': ['APP-07']}, 'OwnersRequest'),
    ('asset-search', {'software': {'vendor_key': '', 'product_key': 'openssl'}}, 'AssetSearchRequest'),
]


@pytest.mark.parametrize('method,payload,schema', CASES)
def test_new_service_methods_auth_contract_and_disabled_scopes(client, client_as, monkeypatch, method, payload, schema):
    path = f'{PREFIX}/{method}'
    monkeypatch.setenv('STOOLS_IRP_SERVICE_TOKEN', '')
    monkeypatch.setenv('STOOLS_IRP_ENRICHMENT_SCOPES', '')
    assert client.post(path, json=payload).status_code == 401
    assert client_as('admin').post(path, json=payload).status_code == 401
    bearer = {'Authorization': 'Bearer new-service-test'}
    assert client.post(path, json=payload, headers=bearer).status_code == 503
    monkeypatch.setenv('STOOLS_IRP_SERVICE_TOKEN', 'new-service-test')
    assert client.post(path, json=payload, headers={'Authorization': 'Bearer wrong'}).status_code == 401
    assert client.post(path, content=b'{', headers={'Content-Type': 'application/json'}).status_code == 401
    assert client.post(path, content=b'{', headers={**bearer, 'Content-Type': 'application/json'}).status_code == 422
    assert client.post(path, json=payload, headers={**bearer, 'Origin': 'https://other.test'}).status_code == 403
    response = client.post(path, json=payload, headers=bearer)
    assert response.status_code == 200
    data = response.json()
    assert data['contract_version'] == '1.1'
    if method == 'asset-search':
        assert data['status'] == 'not_configured'
        assert data['total'] is None and data['results'] == []
    else:
        assert data['results'] == [{'host': 'APP-07', 'status': 'not_configured', 'asset': None, 'owners': []}]
    operation = app.openapi()['paths'][path]['post']
    assert {'HTTPBearer': []} in operation['security']
    assert operation['requestBody']['content']['application/json']['schema']['$ref'].endswith('/' + schema)


def test_exposure_scope_and_source_failure_do_not_leak_or_break_batch(client, db_session, monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    from api.modules.assets.models import Asset
    from api.routers import irp_enrichment

    db_session.add(Asset(name='scope-host', name_key='scope-host', ip='192.0.2.80'))
    db_session.commit()
    monkeypatch.setenv('STOOLS_IRP_SERVICE_TOKEN', 'source-test')
    monkeypatch.setenv('STOOLS_IRP_ENRICHMENT_SCOPES', 'assets')
    calls = []

    def unavailable(db, entity):
        calls.append(entity.value)
        raise SQLAlchemyError('internal private credentials must never appear')

    exists, _ = irp_enrichment.ADAPTERS['exposure']
    monkeypatch.setitem(irp_enrichment.ADAPTERS, 'exposure', (exists, unavailable))
    payload = {'entities': [{'kind': 'host', 'value': 'scope-host'}], 'sources': ['exposure', 'assets']}
    bearer = {'Authorization': 'Bearer source-test'}
    response = client.post(f'{PREFIX}/enrichment', json=payload, headers=bearer)
    exposure, asset = response.json()['results']
    assert calls == []
    assert exposure['status'] == 'not_configured' and exposure['data'] == {}
    assert asset['status'] == 'ok'
    monkeypatch.setenv('STOOLS_IRP_ENRICHMENT_SCOPES', 'exposure,assets')
    response = client.post(f'{PREFIX}/enrichment', json=payload, headers=bearer)
    assert response.status_code == 200
    exposure, asset = response.json()['results']
    assert calls == ['scope-host']
    assert exposure['status'] == 'error' and exposure['data'] == {}
    assert 'credentials' not in response.text
    assert asset['status'] == 'ok'


def test_asset_search_http_successful_empty_snapshot(client, db_session, monkeypatch):
    from api.modules.ksc.models import KscServer, KscSnapshot
    from api.timeutil import utcnow

    server = KscServer(name='complete-empty-file-source')
    db_session.add(server)
    db_session.flush()
    db_session.add(KscSnapshot(server_id=server.id, source='file', collected_at=utcnow(),
                               hosts=0, analyzer_version='test-complete', catalog_inventory_count=0))
    db_session.commit()
    monkeypatch.setenv('STOOLS_IRP_SERVICE_TOKEN', 'empty-test')
    monkeypatch.setenv('STOOLS_IRP_ENRICHMENT_SCOPES', 'software')
    response = client.post(f'{PREFIX}/asset-search', json=CASES[1][1],
                           headers={'Authorization': 'Bearer empty-test'})
    assert response.status_code == 200
    assert response.headers['cache-control'] == 'no-store'
    assert response.json() == {'contract_version': '1.1', 'status': 'ok', 'total': 0,
                               'truncated': False, 'uncomparable_total': 0, 'unresolved_total': 0,
                               'results': [], 'error': None}
