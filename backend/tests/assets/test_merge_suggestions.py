import datetime as dt

import pytest
from sqlalchemy import event, func, select

from api.modules.assets.core.matching import Observed
from api.modules.assets.models import Asset, AssetObservation
from api.modules.assets.services import merge_suggestions as module
from api.modules.assets.services.assets import apply_observation

NOW = dt.datetime(2026, 11, 30, tzinfo=dt.UTC)


def host(db, name, source, ip='', fqdn='', domain='', ips=None, comment='', gone=False):
    asset = Asset(name=name, fqdn=fqdn, domain=domain, ip=ip, last_seen=NOW)
    db.add(asset); db.flush()
    row = AssetObservation(asset_id=asset.id, source=source, source_key=f'{source}-{asset.id}', name=name,
                           fqdn=fqdn, domain=domain, ip=ip, ips=ips or [], extra={'comment': comment},
                           seen_at=NOW, gone_at=NOW if gone else None)
    db.add(row); db.flush()
    return asset, row


def test_exact_identity_priority_dedup_search_and_paging(db_session):
    db = db_session
    a, _ = host(db, 'NODE01$', 'ad', '192.0.2.1', domain='corp.test')
    b, _ = host(db, 'node01.corp.test', 'vm', '192.0.2.1', ips=['2001:db8::1'])
    c, _ = host(db, 'node02', 'ad', '192.0.2.2', fqdn='node02.corp.test')
    _d, _ = host(db, 'NODE02', 'rt', '192.0.2.2')
    body = module.merge_suggestions(db)
    assert body['total'] == 2 and body['limited'] is False
    pair = next(p for p in body['items'] if p['left']['id'] == a.id)
    assert pair['right']['id'] == b.id and pair['preferred_id'] == a.id and pair['confidence'] == 'high'
    assert len(pair['reasons']) == 3  # one pair, several independent reasons
    assert pair['right']['ips'] == ['192.0.2.1', '2001:db8::1']
    assert module.merge_suggestions(db, q='NODE02')['total'] == 1
    assert module.merge_suggestions(db, q='2001:db8::1')['items'][0]['left']['id'] == a.id
    assert len(module.merge_suggestions(db, limit=1, offset=1)['items']) == 1
    assert module.merge_suggestions(db, limit=1, offset=2)['items'] == []
    assert {p['left']['id'] for p in body['items']} == {a.id, c.id}
    assert module.merge_suggestions(db, q='not-present')['total'] == 0


@pytest.mark.parametrize('name,comment,expected', [
    ('nat to node02', 'IN: 192.0.2.2', True),
    ('nat to node02.corp.test', 'IN: 192.0.2.2', True),
    ('nat to renamed', 'IN: 192.0.2.2', True),
    ('nat to node01/02 vip', 'IN: 192.0.2.2', False),
    ('node01/02 vip', '', False),
])
def test_racktables_explicit_nat_but_not_shared_vip(db_session, name, comment, expected):
    db = db_session
    a, _ = host(db, 'node02', 'vm', '192.0.2.2', fqdn='node02.corp.test')
    b, _ = host(db, name, 'rt', '198.51.100.2', comment=comment)
    result = module.merge_suggestions(db)
    assert bool(result['items']) is expected
    if expected:
        assert len(result['items']) == 1 and result['items'][0]['preferred_id'] == a.id
        assert all('RackTables' in r for r in result['items'][0]['reasons'])
        assert result['items'][0]['right']['id'] == b.id


def test_contradictory_nat_target_and_comment_are_not_suggested(db_session):
    db = db_session
    host(db, 'node01', 'vm', '192.0.2.1')
    host(db, 'node02', 'vm', '192.0.2.2')
    host(db, 'nat to node01', 'rt', '198.51.100.1', comment='IN: 192.0.2.2')
    assert module.merge_suggestions(db)['total'] == 0


@pytest.mark.parametrize('ip', ['127.0.0.1', '::1', '169.254.1.1', 'fe80::1', '0.0.0.0', '224.0.0.1', '172.17.0.1', '172.31.255.255'])
def test_reusable_addresses_do_not_identify_hosts(db_session, ip):
    host(db_session, 'one', 'vm', ip)
    host(db_session, 'different', 'rt', ip)
    assert module.merge_suggestions(db_session)['total'] == 0


def test_unique_ip_only_requires_review_but_shared_or_same_source_ip_does_not(db_session):
    db = db_session
    a, _ = host(db, 'one', 'vm', '192.0.2.1')
    b, _ = host(db, 'different', 'rt', '192.0.2.1')
    pair = module.merge_suggestions(db)['items'][0]
    assert pair['confidence'] == 'review' and pair['warnings'] and pair['left']['id'] == a.id and pair['right']['id'] == b.id
    host(db, 'third', 'ad', '192.0.2.1')
    assert module.merge_suggestions(db)['total'] == 0
    host(db, 'old-name', 'vm', '192.0.2.4')
    host(db, 'new-name', 'vm', '192.0.2.4')
    assert module.merge_suggestions(db)['total'] == 0


def test_domain_conflicts_distinct_ad_ids_and_gone_or_merged_assets(db_session):
    db = db_session
    host(db, 'same', 'vm', '192.0.2.1', fqdn='same.one.test')
    host(db, 'same', 'rt', '192.0.2.1', fqdn='same.two.test')
    host(db, 'duplicate', 'ad', '192.0.2.2', fqdn='duplicate.corp.test')
    host(db, 'duplicate', 'ad', '192.0.2.2', fqdn='duplicate.corp.test')
    live, _ = host(db, 'live', 'vm', '192.0.2.3')
    host(db, 'live', 'rt', '192.0.2.3', gone=True)
    merged, _ = host(db, 'live', 'rt', '192.0.2.3'); merged.merged_into = live.id
    db.flush()
    assert module.merge_suggestions(db)['total'] == 0


def test_api_is_read_only_and_existing_merge_preserves_import_identity(db_session, client_as):
    db = db_session
    a, _ = host(db, 'node', 'ad', '192.0.2.1', fqdn='node.corp.test')
    b, row = host(db, 'nat to node', 'rt', '198.51.100.1', comment='IN: 192.0.2.1')
    key = row.source_key; db.commit()
    before = db.scalar(select(func.count()).select_from(Asset))
    reader = client_as('auditor')
    result = reader.get('/api/assets/assets/merge-suggestions', params={'q': 'node'})
    assert result.status_code == 200 and result.json()['total'] == 1
    assert reader.post(f'/api/assets/assets/{a.id}/merge', json={'other_id': b.id}).status_code == 403
    assert db.scalar(select(func.count()).select_from(Asset)) == before
    assert reader.get('/api/assets/assets/merge-suggestions', params={'limit': 0}).status_code == 422
    assert reader.get('/api/assets/assets/merge-suggestions', params={'offset': -1}).status_code == 422
    assert reader.get('/api/assets/assets/merge-suggestions', params={'q': 'x' * 256}).status_code == 422
    client = client_as('analyst')
    response = client.post(f'/api/assets/assets/{a.id}/merge', json={'other_id': b.id, 'preserve_ips': True})
    assert response.status_code == 200
    assert response.json()['fqdn'] == 'node.corp.test' and '198.51.100.1' in response.json()['preserved_ips']
    assert client.get('/api/assets/assets/merge-suggestions').json()['total'] == 0
    db.expire_all()  # the HTTP merge used another session; imports start with fresh state
    updated, _ = apply_observation(db, Observed(source='rt', source_key=key, name='changed label', ip='198.51.100.1', seen_at=NOW))
    assert updated.id == a.id


def test_scan_uses_bounded_query_count_and_reports_pair_limit(db_session, monkeypatch):
    db = db_session
    for n in range(12):
        host(db, f'node{n}', 'vm', f'192.0.2.{n + 1}')
        host(db, f'node{n}', 'rt', f'192.0.2.{n + 1}')
    calls=[]
    def count(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith('SELECT'): calls.append(statement)
    event.listen(db.get_bind(), 'before_cursor_execute', count)
    try:
        assert module.merge_suggestions(db)['total'] == 12
    finally:
        event.remove(db.get_bind(), 'before_cursor_execute', count)
    assert len(calls) == 3  # Two inventory scans and one batched manual-endpoint exclusion.
    monkeypatch.setattr(module, 'MAX_PAIRS', 1)
    assert module.merge_suggestions(db)['limited'] is True
    assert module.merge_suggestions(db, q='node11')['total'] == 1


def test_conflicting_fqdn_downgrades_an_otherwise_strong_match(db_session):
    host(db_session, 'alias', 'vm', '192.0.2.10', fqdn='first.corp.test')
    host(db_session, 'alias', 'rt', '192.0.2.10', fqdn='second.corp.test')
    pair = module.merge_suggestions(db_session)['items'][0]
    assert pair['confidence'] == 'review'
    assert any('FQDN' in warning for warning in pair['warnings'])


def test_qualified_nat_target_disambiguates_same_short_name(db_session):
    db = db_session
    target, _ = host(db, 'node', 'ad', '192.0.2.10', fqdn='node.corp.test')
    host(db, 'node', 'vm', '192.0.2.11', fqdn='node.dmz.test')
    nat, _ = host(db, 'nat to node', 'rt', '198.51.100.10', fqdn='nat to node.corp.test', domain='corp.test')
    pairs = module.merge_suggestions(db)['items']
    assert len(pairs) == 1
    assert {pairs[0]['left']['id'], pairs[0]['right']['id']} == {target.id, nat.id}
