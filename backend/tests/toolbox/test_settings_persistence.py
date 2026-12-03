"""Rules survive partial updates, stale forms and loss of the settings DB row."""
import json

from sqlalchemy import delete

from api.modules.toolbox.models import ToolboxSettings

URL = '/api/toolbox/settings'
RULES = {'words': [{'word': 'SyntheticProject', 'alias': 'ProjectX'}],
         'subnets': [{'cidr': '10.1.0.0/24', 'to': '10.201.0.0/24'}], 'retention_days': 7}


def save(client, body):
    current = client.get(URL).json()
    response = client.put(URL, json={**body, 'revision': current.get('revision')})
    assert response.status_code == 200
    return response.json()


def test_partial_save_keeps_lists(auth_client):
    save(auth_client, RULES)
    response = auth_client.put(URL, json={'retention_days': 14})
    assert response.status_code == 200
    assert response.json()['words'] == RULES['words']
    assert response.json()['subnets'] == RULES['subnets']


def test_old_form_cannot_clear_lists(auth_client):
    old = auth_client.get(URL).json()
    save(auth_client, RULES)
    assert auth_client.put(URL, json=old).status_code == 409
    assert auth_client.get(URL).json()['words'] == RULES['words']
    assert auth_client.put(URL, json={'words': [], 'subnets': []}).status_code == 409


def test_explicit_clear_and_restore_empty(auth_client, db_session):
    save(auth_client, RULES)
    save(auth_client, {'words': [], 'subnets': []})
    db_session.execute(delete(ToolboxSettings)); db_session.commit()
    restored = auth_client.get(URL).json()
    assert restored['words'] == [] and restored['subnets'] == []


def test_missing_db_row_restores_persistent_rules(auth_client, db_session, app_settings):
    save(auth_client, RULES)
    backup = app_settings.data_dir / 'toolbox/settings.json'
    assert backup.is_file()
    assert backup.stat().st_mode & 0o777 == 0o600
    assert 'key' not in json.loads(backup.read_text())
    db_session.execute(delete(ToolboxSettings)); db_session.commit()
    restored = auth_client.get(URL).json()
    assert {key: restored[key] for key in RULES} == RULES


def test_invalid_backup_does_not_initialize_empty_settings(auth_client, db_session, app_settings):
    save(auth_client, RULES)
    backup = app_settings.data_dir / 'toolbox/settings.json'
    backup.write_text('{broken')
    db_session.execute(delete(ToolboxSettings)); db_session.commit()
    assert auth_client.get(URL).status_code == 503
    assert db_session.get(ToolboxSettings, 1) is None
    assert backup.read_text() == '{broken'


def test_unwritable_backup_does_not_commit_changes(auth_client, db_session, monkeypatch):
    from api.modules.toolbox.services import settings_store
    saved = save(auth_client, RULES)

    def fail(*args, **kwargs):
        raise OSError('synthetic disk error')

    monkeypatch.setattr(settings_store.tempfile, 'mkstemp', fail)
    response = auth_client.put(URL, json={**saved, 'words': []})
    assert response.status_code == 503
    db_session.expire_all()
    assert db_session.get(ToolboxSettings, 1).words == RULES['words']


def test_failed_publication_is_not_reported_as_saved(auth_client, app_settings, monkeypatch):
    from api.modules.toolbox.services import settings_store
    saved = save(auth_client, RULES)
    path = app_settings.data_dir / 'toolbox/settings.json'
    before = path.read_bytes()

    def fail(*args, **kwargs):
        raise OSError('synthetic rename failure')

    with monkeypatch.context() as patch:
        patch.setattr(settings_store.os, 'replace', fail)
        response = auth_client.put(URL, json={**saved, 'retention_days': 12})
    assert response.status_code == 503
    assert path.read_bytes() == before
    # DB commit succeeded; rereading repairs the backup from the authoritative DB row.
    assert auth_client.get(URL).json()['retention_days'] == 12
    assert json.loads(path.read_text())['retention_days'] == 12
    assert not list(path.parent.glob('.settings-*'))


def test_clearing_one_list_preserves_the_other(auth_client):
    saved = save(auth_client, RULES)
    response = auth_client.put(URL, json={'words': [], 'revision': saved['revision']})
    assert response.status_code == 200
    assert response.json()['words'] == []
    assert response.json()['subnets'] == RULES['subnets']


def test_concurrent_forms_keep_db_and_snapshot_consistent(auth_client, app_settings):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    saved = save(auth_client, RULES)
    ready = Barrier(2)

    def submit(alias):
        ready.wait(timeout=10)
        return auth_client.put(URL, json={**saved, 'words': [{'word': 'SyntheticProject', 'alias': alias}]})

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit, alias) for alias in ('First', 'Second')]
        responses = [future.result(timeout=20) for future in futures]
    assert sorted(r.status_code for r in responses) == [200, 409]
    winner = next(r.json() for r in responses if r.status_code == 200)
    stored = json.loads((app_settings.data_dir / 'toolbox/settings.json').read_text())
    assert stored['words'] == winner['words']
    assert auth_client.get(URL).json()['words'] == winner['words']
