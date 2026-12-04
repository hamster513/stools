"""InventoryFeed trust boundary, idempotency, permissions and schedule integration."""
import datetime as dt
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select

from api.crypto import decrypt
from api.jobs import JobCancelled
from api.modules.assets.core import inventoryfeed as core
from api.modules.assets.core import inventoryfeed_worker as worker
from api.modules.assets.core.matching import Observed
from api.modules.assets.models import Asset, AssetInventoryFeed, AssetObservation
from api.modules.assets.routers import inventoryfeed as routes
from api.modules.assets.services import inventoryfeed as svc
from api.modules.assets.services.assets import apply_observation
from api.platform.sync_queue.adapters import SourceUnavailable, start_task
from api.platform.sync_queue.catalog import is_queueable, resolve

CFG = {'title':'Infra', 'host':'sql.example.test', 'realm':'EXAMPLE.TEST', 'username':'svc@example.test', 'password':'test-secret', 'host_prefixes':['srv-', 'app-']}
ROW = {'HostName':'srv-01.example.test', 'Name':'system name', 'CIEbuild':'build A', 'OStype':'Linux', 'Itemtype':'server', 'PrimaryRole':'PROD'}


def create(client, **patch):
    response = client.post('/api/assets/inventoryfeed', json={**CFG, **patch})
    assert response.status_code == 201, response.text
    return response.json()


def run(client, feed_id):
    result = client.post(f'/api/assets/inventoryfeed/{feed_id}/run')
    assert result.status_code == 202, result.text
    return client.get(f"/api/assets/jobs/{result.json()['job_id']}").json()


@pytest.mark.parametrize('mode', ['check', 'preview', 'import'])
def test_empty_host_filter_stops_before_authentication(monkeypatch, mode):
    monkeypatch.setenv('STOOLS_INVENTORYFEED_HOST_PREFIXES', 'legacy-')
    monkeypatch.setattr(worker.subprocess, 'run', lambda *args, **kwargs: pytest.fail('unexpected authentication'))
    result = worker.collect({'config': {**CFG, 'host_prefixes': []}, 'mode': mode})
    assert 'Префиксы хостов' in result['error']


@pytest.fixture
def feed_data(monkeypatch):
    rows = [ROW.copy()]
    def fetch(cfg, *args, **kwargs):
        core.query(1, cfg.host_prefixes)
        return {'rows': list(rows), 'truncated': False, 'authentication': 'Kerberos'}
    monkeypatch.setattr(svc, 'spawn', lambda fn: fn())
    monkeypatch.setattr(svc, 'fetch', fetch)
    monkeypatch.setattr(routes, 'fetch', fetch)
    return rows


@pytest.mark.parametrize('field,value', [('host','sql;UID=evil'), ('host','127.0.0.1'), ('realm','EXAMPLE.TEST\n[realms]'),
    ('kdc','evil.test:88\nother=bad'), ('username','DOMAIN\\svc'), ('database','InventoryFeed;PWD=bad'), ('password','secret\nnext')])
def test_rejects_configuration_injection(field, value):
    with pytest.raises(ValidationError):
        core.FeedIn(**{**CFG, field: value})


def test_fixed_query_and_no_password_in_connection_string():
    cfg = core.FeedIn(**CFG)
    sql, params = core.query(51, cfg.host_prefixes)
    assert sql.count('?') == len(params) == len(core.ROLES) + 1 + 4
    assert 'TOP (51)' in sql and 'HostName LIKE ?' in sql and 'Name LIKE ?' in sql
    assert params[-4:] == ('srv-%', 'app-%', 'srv-%', 'app-%') and 'PROD' in params
    connection = core.connection_string(cfg)
    assert 'Trusted_Connection=yes' in connection and 'TrustServerCertificate=no' in connection
    assert cfg.password not in connection and 'UID=' not in connection
    assert cfg.password not in repr(cfg)


def test_worker_uses_stdin_and_cleans_isolated_cache(monkeypatch):
    captured = {}
    original = os.environ.get('KRB5CCNAME')
    class Process:
        returncode = 0
        def __init__(self, args, **kwargs):
            captured.update(args=args, **kwargs)
        def communicate(self, input=None, timeout=None):
            assert json.loads(input)['config']['password'] == CFG['password']
            assert Path(captured['env']['KRB5_CONFIG']).parent.stat().st_mode & 0o777 == 0o700
            return b'{"rows":[],"truncated":false}', None
        def poll(self):
            return 0
    monkeypatch.setattr(core.subprocess, 'Popen', Process)
    core.fetch(core.FeedIn(**CFG), 'check')
    assert CFG['password'] not in str(captured['args'])
    assert 'KRB5_TRACE' not in captured['env']
    assert not Path(captured['env']['KRB5_CONFIG']).parent.exists()
    assert os.environ.get('KRB5CCNAME') == original


def test_cancel_kills_worker_group_and_removes_cache(monkeypatch):
    captured = {}
    class Process:
        pid = 1234567
        def __init__(self, args, **kwargs): captured.update(kwargs)
        def poll(self): return None
        def communicate(self, **kwargs): return b'', None
    monkeypatch.setattr(core.subprocess, 'Popen', Process)
    monkeypatch.setattr(core.os, 'killpg', lambda pid, sig: captured.update(killed=pid))
    def cancel(): raise JobCancelled()
    with pytest.raises(JobCancelled): core.fetch(core.FeedIn(**CFG), 'import', cancel)
    assert captured['killed'] == Process.pid
    assert not Path(captured['env']['KRB5_CONFIG']).parent.exists()


def test_kerberos_errors_do_not_echo_remote_text(monkeypatch, tmp_path):
    monkeypatch.setenv('KRB5_CONFIG', str(tmp_path / 'krb5.conf'))
    def kinit(args, **kw):
        assert CFG['password'] not in str(args)
        assert kw['input'] == (CFG['password']+'\n').encode()
        return SimpleNamespace(returncode=1, stderr=f'Preauthentication failed {CFG["password"]}'.encode())
    monkeypatch.setattr(worker.subprocess, 'run', kinit)
    result = worker.collect({'config': CFG, 'mode': 'check'})
    assert 'Kerberos' in result['error'] and CFG['password'] not in result['error']


def test_import_matches_ad_retains_priority_metadata_and_repeat(assets_admin, db_session, feed_data):
    at = dt.datetime.now(dt.UTC) - dt.timedelta(days=10)
    asset, _ = apply_observation(db_session, Observed(source='ad', source_key='sid-1', name='srv-01',
        fqdn='srv-01.example.test', domain='example.test', os='Windows', seen_at=at))
    asset_id = asset.id
    db_session.commit()
    feed_data.append({**ROW, 'CIEbuild': 'build B'})
    feed_data.append(ROW.copy())
    feed = create(assets_admin)
    assert run(assets_admin, feed['id'])['status'] == 'done'
    assert run(assets_admin, feed['id'])['status'] == 'done'
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(Asset)) == 1
    obs = db_session.scalar(select(AssetObservation).where(AssetObservation.source == 'inventoryfeed'))
    assert obs.asset_id == asset_id and len(obs.extra['rows']) == 2
    assert db_session.get(Asset, asset_id).name == 'srv-01'
    assert db_session.get(Asset, asset_id).os == 'Windows'
    detail = assets_admin.get(f'/api/assets/assets/{asset_id}').json()
    assert any(o['source'] == 'inventoryfeed' and o['extra']['rows'] for o in detail['observations'])
    filtered = assets_admin.get('/api/assets/assets', params={'source_has': 'inventoryfeed'})
    assert filtered.status_code == 200 and filtered.json()['total'] == 1


def test_gone_is_connection_scoped_empty_or_failure_preserves_data(assets_admin, db_session, feed_data, monkeypatch):
    one, two = create(assets_admin), create(assets_admin, title='Second')
    assert run(assets_admin, one['id'])['status'] == 'done'
    assert run(assets_admin, two['id'])['status'] == 'done'
    feed_data[:] = [{**ROW, 'HostName':'srv-02.example.test'}]
    assert run(assets_admin, one['id'])['status'] == 'done'
    db_session.expire_all()
    observed = list(db_session.scalars(select(AssetObservation).where(AssetObservation.source == 'inventoryfeed')))
    assert sum(o.gone_at is not None for o in observed) == 1
    assert next(o for o in observed if o.source_key.startswith(f"{two['id']}:")).gone_at is None
    before = [(o.id, o.asset_id, o.gone_at, o.extra) for o in observed]
    feed_data.clear()
    assert run(assets_admin, one['id'])['status'] == 'failed'
    def fail(*args): raise core.FeedError('SQL: timeout')
    monkeypatch.setattr(svc, 'fetch', fail)
    assert run(assets_admin, one['id'])['status'] == 'failed'
    db_session.expire_all()
    assert [(o.id, o.asset_id, o.gone_at, o.extra) for o in observed] == before


def test_merge_keeps_source_identity(assets_admin, db_session, feed_data):
    feed_data.append({**ROW, 'HostName':'srv-02.example.test'})
    feed = create(assets_admin)
    assert run(assets_admin, feed['id'])['status'] == 'done'
    ids = list(db_session.scalars(select(Asset.id).order_by(Asset.id)))
    assert len(ids) == 2
    assert assets_admin.post(f'/api/assets/assets/{ids[0]}/merge', json={'other_id': ids[1]}).status_code == 200
    assert run(assets_admin, feed['id'])['status'] == 'done'
    db_session.expire_all()
    assert db_session.get(Asset, ids[1]).merged_into == ids[0]
    assert set(db_session.scalars(select(AssetObservation.asset_id))) == {ids[0]}


def test_credentials_permissions_preview_and_calendar(assets_admin, client_as, db_session, feed_data):
    feed = create(assets_admin)
    path = f"/api/assets/inventoryfeed/{feed['id']}"
    assert 'password' not in feed and feed['password_set']
    saved = db_session.get(AssetInventoryFeed, feed['id'])
    assert saved.password != CFG['password'] and decrypt(saved.password) == CFG['password']
    for field, value in [('host','other.example.test'), ('port',1433), ('database','Other'), ('realm','OTHER.TEST'),
                         ('username','other@example.test'), ('kdc','dc.example.test'), ('verify_tls',False)]:
        assert assets_admin.put(path,json={**CFG,'password':'',field:value}).status_code == 422
    assert assets_admin.put(path,json={**CFG,'password':'','title':'Renamed'}).status_code == 200
    assert assets_admin.post(path+'/check').json()['authentication'] == 'Kerberos'
    assert assets_admin.post(path+'/preview').json()['rows'] == feed_data
    assert db_session.scalar(select(func.count()).select_from(Asset)) == 0
    writer, reader = client_as({'assets':'write'}), client_as({'assets':'read'})
    for client in (writer, reader):
        assert client.get('/api/assets/inventoryfeed').status_code == 200
        for suffix in ('/check','/preview'):
            assert client.post(path+suffix).status_code == 403
        assert client.put(path,json=CFG).status_code == 403
        assert client.delete(path).status_code == 403
    assert reader.post(path+'/run').status_code == 403
    assert writer.post(path+'/run').status_code == 202
    sched = assets_admin.put(f"/api/settings/schedules/assets/inventoryfeed/{feed['id']}",
        json={'run_time':'03:15','weekdays':[0,2,4],'interval_hours':24,'enabled':True})
    assert sched.status_code == 200, sched.text
    assert sched.json()['run_time'] == '03:15' and sched.json()['weekdays'] == [0,2,4]
    assert is_queueable('assets','inventoryfeed')
    task = resolve(db_session, f"assets/inventoryfeed/{feed['id']}")
    assert start_task(db_session, task, 'test', {}) is not None
    assert assets_admin.put(path,json={**CFG,'enabled':False}).status_code == 200
    db_session.expire_all()
    with pytest.raises(SourceUnavailable): start_task(db_session,task,'test',{})
    assert assets_admin.delete(path).status_code == 204


def test_partial_or_write_error_rolls_back_all_assets(assets_admin, db_session, feed_data, monkeypatch):
    feed = create(assets_admin)
    with monkeypatch.context() as m:
        m.setattr(svc, 'fetch', lambda *a: {'rows':feed_data,'truncated':True})
        assert run(assets_admin,feed['id'])['status'] == 'failed'
    assert db_session.scalar(select(func.count()).select_from(Asset)) == 0
    feed_data.append({**ROW, 'HostName':'srv-02.example.test'})
    original = svc.apply_observation
    calls = []
    def broken(*args, **kw):
        calls.append(1)
        if len(calls) == 2: raise core.FeedError('write interrupted')
        return original(*args, **kw)
    monkeypatch.setattr(svc, 'apply_observation', broken)
    assert run(assets_admin,feed['id'])['status'] == 'failed'
    db_session.expire_all()
    assert db_session.scalar(select(func.count()).select_from(Asset)) == 0
    assert db_session.scalar(select(func.count()).select_from(AssetObservation)) == 0
    assert db_session.get(AssetInventoryFeed,feed['id']).last_run_at is None


def test_sql_worker_read_only_query_preview_and_safe_sql_errors(monkeypatch, tmp_path):
    import sys

    monkeypatch.setenv('KRB5_CONFIG', str(tmp_path/'krb5.conf'))
    monkeypatch.setattr(worker.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=0))
    events = []
    class SqlError(Exception): pass
    class Cursor:
        def execute(self, sql, params):
            assert sql.startswith('SELECT TOP (51)')
            events.append(('query',len(params)))
        def __iter__(self): return iter([tuple(ROW[key] for key in core.COLUMNS)] * 51)
    class Connection:
        def cursor(self): return Cursor()
        def rollback(self): events.append('rollback')
        def close(self): events.append('close')
    def connect(connection, **kwargs):
        assert kwargs['autocommit'] is False
        assert CFG['password'] not in connection
        return Connection()
    driver = SimpleNamespace(pooling=True, drivers=lambda:['ODBC Driver 18 for SQL Server'], connect=connect, Error=SqlError)
    monkeypatch.setitem(sys.modules,'pyodbc',driver)
    result = worker.collect({'config': CFG, 'mode':'preview'})
    assert result['truncated'] is True and len(result['rows']) == 50
    assert events[-2:] == ['rollback','close'] and driver.pooling is False
    def fail_connect(*a, **k): raise SqlError(CFG['password'])
    driver.connect = fail_connect
    error = worker.collect({'config':CFG,'mode':'check'})['error']
    assert 'билет Kerberos получен' in error and CFG['password'] not in error



def test_real_worker_module_does_not_shadow_dns(monkeypatch, tmp_path):
    binary = tmp_path / 'kinit'
    binary.write_text('#!/bin/sh\nprintf "Preauthentication failed" >&2\nexit 1\n')
    binary.chmod(0o700)
    monkeypatch.setenv('PATH', str(tmp_path) + os.pathsep + os.environ['PATH'])
    with pytest.raises(core.FeedError, match='Kerberos: неверный пароль'):
        core.fetch(core.FeedIn(**CFG), 'check')


@pytest.mark.parametrize('prefixes', [['bad%'], ['ab_cd'], ['-abc'], ['a' * 64], ['a;DROP'], ['a b'], ['хост'], [str(i) for i in range(129)]])
def test_prefix_validation_rejects_wildcards_and_invalid_values(prefixes):
    with pytest.raises(ValidationError):
        core.FeedIn(**{**CFG, 'host_prefixes': prefixes})
    with pytest.raises(core.FeedError):
        core.query(1, prefixes)


def test_prefix_normalization_boundaries_and_no_environment_fallback(monkeypatch):
    monkeypatch.setenv('STOOLS_INVENTORYFEED_HOST_PREFIXES', 'invalid%')
    cfg = core.FeedIn(**{**CFG, 'host_prefixes': [' Srv- ', 'Srv-', 'srv-', 'a' * 63]})
    assert cfg.host_prefixes == ['Srv-', 'srv-', 'a' * 63]
    sql, params = core.query(1, cfg.host_prefixes)
    assert 'Srv-' not in sql and params[-6:-3] == ('Srv-%', 'srv-%', 'a' * 63 + '%')
    assert len(core.FeedIn(**{**CFG, 'host_prefixes': [str(i) for i in range(128)]}).host_prefixes) == 128
    with pytest.raises(core.FeedError):
        core.query(1, [])


def test_prefix_save_compatibility_and_independent_connections(assets_admin, db_session, feed_data):
    old_payload = {key: value for key, value in CFG.items() if key != 'host_prefixes'}
    assert assets_admin.post('/api/assets/inventoryfeed', json=old_payload).status_code == 422
    assert assets_admin.post('/api/assets/inventoryfeed', json={**CFG, 'host_prefixes': []}).status_code == 422
    first, second = create(assets_admin), create(assets_admin, host_prefixes=['Other-'])
    path = f"/api/assets/inventoryfeed/{first['id']}"
    saved = db_session.get(AssetInventoryFeed, first['id'])
    encrypted = saved.password
    result = assets_admin.put(path, json={**CFG, 'password': '', 'host_prefixes': ['  Srv- ', 'Srv-', 'app-']})
    assert result.status_code == 200 and result.json()['host_prefixes'] == ['Srv-', 'app-']
    result = assets_admin.put(path, json={**old_payload, 'password': '', 'title': 'Old client'})
    assert result.status_code == 200 and result.json()['host_prefixes'] == ['Srv-', 'app-']
    assert assets_admin.put(path, json={**CFG, 'password': '', 'host_prefixes': []}).status_code == 422
    db_session.expire_all()
    assert saved.password == encrypted
    assert db_session.get(AssetInventoryFeed, second['id']).host_prefixes == ['Other-']
    # A legacy, unconfigured row is readable/editable but cannot query or import.
    saved.host_prefixes = []
    db_session.commit()
    assert assets_admin.get('/api/assets/inventoryfeed').status_code == 200
    assert assets_admin.put(path, json={**old_payload, 'password': ''}).status_code == 200
    for mode in ('check', 'preview'):
        response = assets_admin.post(path + '/' + mode)
        assert response.status_code == 502 and 'Префиксы хостов' in response.text
    assert run(assets_admin, first['id'])['status'] == 'failed'
    assert db_session.scalar(select(func.count()).select_from(Asset)) == 0


def test_each_launch_mode_uses_saved_prefixes(assets_admin, db_session, feed_data, monkeypatch):
    monkeypatch.setenv('STOOLS_INVENTORYFEED_HOST_PREFIXES', 'invalid%')
    feed = create(assets_admin, host_prefixes=['Specific-'])
    captured = []
    def fetch(cfg, mode, *args):
        captured.append((mode, cfg.host_prefixes))
        core.query(1, cfg.host_prefixes)
        return {'rows': list(feed_data), 'truncated': False, 'authentication': 'Kerberos'}
    monkeypatch.setattr(routes, 'fetch', fetch)
    monkeypatch.setattr(svc, 'fetch', fetch)
    path = f"/api/assets/inventoryfeed/{feed['id']}"
    assert assets_admin.post(path + '/check').status_code == 200
    assert assets_admin.post(path + '/preview').status_code == 200
    assert run(assets_admin, feed['id'])['status'] == 'done'
    task = resolve(db_session, f"assets/inventoryfeed/{feed['id']}")
    assert start_task(db_session, task, 'test', {}) is not None
    assert captured == [(mode, ['Specific-']) for mode in ('check', 'preview', 'import', 'import')]


def test_filter_change_during_import_discards_results(assets_admin, db_session, monkeypatch):
    feed = create(assets_admin)
    monkeypatch.setattr(svc, 'spawn', lambda fn: fn())
    def fetch(*args):
        response = assets_admin.put(f"/api/assets/inventoryfeed/{feed['id']}", json={**CFG, 'password': '', 'host_prefixes': ['changed-']})
        assert response.status_code == 200
        return {'rows': [ROW], 'truncated': False}
    monkeypatch.setattr(svc, 'fetch', fetch)
    job = run(assets_admin, feed['id'])
    assert job['status'] == 'failed' and 'изменились' in job['error']
    assert db_session.scalar(select(func.count()).select_from(Asset)) == 0
    assert db_session.scalar(select(func.count()).select_from(AssetObservation)) == 0
    assert db_session.get(AssetInventoryFeed, feed['id']).last_run_at is None


@pytest.mark.parametrize('legacy,expected', [(None, []), (' Srv-,app-,Srv- ', ['Srv-', 'app-']), ('', []), ('bad%', []), ('ab_cd', []), (','.join(str(i) for i in range(129)), [])])
def test_prefix_migration_copies_valid_legacy_filter_only(monkeypatch, migrated_database, legacy, expected):
    import importlib

    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    migration = importlib.import_module('api.db.migrations.versions.071dac62b9fe_inventoryfeed_prefixes')
    if legacy is None:
        monkeypatch.delenv('STOOLS_INVENTORYFEED_HOST_PREFIXES', raising=False)
    else:
        monkeypatch.setenv('STOOLS_INVENTORYFEED_HOST_PREFIXES', legacy)
    # Isolated table: never downgrade or change the shared test database.
    with migrated_database.begin() as conn:
        conn.execute(sa.text('CREATE TEMP TABLE asset_inventoryfeed (id INTEGER PRIMARY KEY, password TEXT) ON COMMIT DROP'))
        conn.execute(sa.text("INSERT INTO asset_inventoryfeed VALUES (1, 'encrypted-one'), (2, 'encrypted-two')"))
        monkeypatch.setattr(migration, 'op', Operations(MigrationContext.configure(conn)))
        migration.upgrade()
        rows = conn.execute(sa.text('SELECT id, password, host_prefixes FROM asset_inventoryfeed ORDER BY id LIMIT 2')).all()
        assert [(row[0], row[1]) for row in rows] == [(1, 'encrypted-one'), (2, 'encrypted-two')]
        assert [row[2] for row in rows] == [expected, expected]
        conn.execute(sa.text("INSERT INTO asset_inventoryfeed (id, password) VALUES (3, 'new')"))
        assert conn.scalar(sa.text('SELECT host_prefixes FROM asset_inventoryfeed WHERE id=3 LIMIT 1')) == []
