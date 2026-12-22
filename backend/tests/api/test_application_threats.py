"""Reassessment uses saved observations, local feeds and a serialized, source-independent queue item."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from api.modules.assets.models import LifecycleRelease, LifecycleSource
from api.modules.radar import application_threats as threats
from api.modules.vm.ghsa_models import VmRefGhsa, VmRefGhsaPackage
from api.modules.vm.models import VmJob, VmRefEpss, VmRefKev, VmRefNvd, VmRefState
from api.platform.sync_queue import worker
from api.platform.sync_queue.models import SyncRun, SyncStep, SyncTaskConfig
from api.timeutil import utcnow
from tests.api.test_radar_technologies import CVE, GHSA, references, upload
from tests.assets import test_external_collection as collection

scope = collection.scope
NAME = 'web.example.org'
TASK = {'module': 'radar', 'kind': 'application_refresh', 'target_id': 0}


def test_impact_keeps_paths_four_states_and_one_id_across_both_feeds(scope, db_session):
    child = collection.site('https://web.example.org/api/')
    child['technologies'] = [{'name': 'jquery', 'version': '2.1.1', 'inferred': True}]
    upload(scope, [{'name': 'jquery', 'version': '2.1.1'}, {'name': 'jquery', 'version': '3.0.0'},
                   {'name': 'other', 'version': '1.0.0'}], pages=[child], alternate=[{'name': 'jquery'}])
    assert not threats.collect_technologies(db_session, [NAME], bulletin=CVE)[NAME]
    references(db_session)
    db_session.add_all([VmRefKev(cve_id=CVE), VmRefEpss(cve_id=CVE, epss=.73, percentile=.9)])
    nvd = db_session.get(VmRefNvd, CVE)
    nvd.cvss_v3 = 9.3
    db_session.commit()
    initial = threats.collect_technologies(db_session, [NAME])[NAME]
    assert len(initial) == 5
    assert [(r['version'], r['outside_ids']) for r in initial if r['outside_ids']] == [('3.0.0', [CVE])]
    assert {f['status'] for row in initial for f in row['findings']} == {'matched', 'review'}
    result = threats.collect_technologies(db_session, [NAME], bulletin=GHSA.upper())[NAME]
    assert all('outside_ids' not in row for row in result)
    assert len(result) == 4
    assert result == threats.collect_technologies(db_session, [NAME], bulletin=CVE.lower())[NAME]
    assert {(r['port'], r['path'], r['findings'][0]['status']) for r in result} == {
        (443, '/', 'matched'), (443, '/api/', 'review'), (80, '/', 'unknown'), (443, '/', 'outside')}
    for row in result:
        finding, = row['findings']
        assert finding['id'] == CVE and finding['aliases'] == [GHSA]
        assert finding['kev'] is True and finding['epss'] == .73 and finding['severity'] == 'critical'
    nvd.description = 'Updated bulletin'
    db_session.commit()
    updated = threats.collect_technologies(db_session, [NAME], bulletin=CVE)[NAME]
    assert updated[0]['findings'][0]['fingerprint'] != result[0]['findings'][0]['fingerprint']
    db_session.get(VmRefGhsaPackage, (GHSA, 0)).ranges = [
        {'type': 'ECOSYSTEM', 'events': [{'introduced': '0'}, {'fixed': '3.2.0'}]}]
    db_session.commit()
    changed = threats.collect_technologies(db_session, [NAME], bulletin=CVE)[NAME]
    assert changed[0]['findings'][0]['fingerprint'] != updated[0]['findings'][0]['fingerprint']
    assert not any(r['outside_ids'] for r in threats.collect_technologies(db_session, [NAME])[NAME])


def test_outside_requires_verified_ranges_complete_feeds_and_direct_version(scope, db_session):
    upload(scope, [{'name': 'jquery', 'version': '3.0.0'}],
           alternate=[{'name': 'jquery', 'version': '3.0.0', 'inferred': True}])

    def outside():
        return {r['port']: r['outside_ids'] for r in threats.collect_technologies(db_session, [NAME])[NAME]}

    assert outside() == {80: [], 443: []}
    references(db_session)
    assert outside() == {80: [], 443: [CVE]}
    advisory = db_session.get(VmRefGhsa, GHSA)
    advisory.reviewed = False
    db_session.commit()
    assert outside() == {80: [], 443: []}
    advisory.reviewed = True
    db_session.get(VmRefNvd, CVE).applicability_loaded = False
    db_session.commit()
    assert outside() == {80: [], 443: []}


def test_eol_only_on_exact_release(scope, db_session):
    upload(scope, [{'name': 'nginx', 'version': '1.0.0'}, {'name': 'nginx', 'version': '1.0.1'}])
    now = utcnow()
    db_session.add(LifecycleSource(id='local', source_url='https://example.org/', checked_at=now))
    db_session.flush()
    db_session.add(LifecycleRelease(product='nginx', cycle='1.0.0', source_id='local', last_seen_at=now,
                                    source_url='https://example.org/', state='eol', extension='none'))
    db_session.commit()
    data = threats.collect_technologies(db_session, [NAME])[NAME]
    assert {r['version']: r['eol'] for r in data} == {'1.0.0': True, '1.0.1': None}


def test_local_explanation_uses_advisory_only_and_refuses_remote(scope, db_session, monkeypatch):
    references(db_session)
    db_session.get(VmRefNvd, CVE).description = 'Public bulletin'
    db_session.commit()
    cfg = SimpleNamespace(provider='ollama')
    prompts = []

    def settings(task, *, data_class):
        assert task == 'vulnerability_assistant' and data_class == 'internal'
        return cfg

    def completion(prompt, schema, **options):
        prompts.append(prompt)
        return '{"summary": "Проверить условия"}'

    monkeypatch.setattr(threats, 'load_llm', lambda db: SimpleNamespace(for_task=settings))
    monkeypatch.setattr(threats, 'OllamaCompletion', lambda model: SimpleNamespace(complete=completion))
    item = {'id': CVE, 'status': 'review', 'domain': NAME}
    assert threats.explain(db_session, item) == 'Проверить условия'
    assert NAME not in prompts[0] and 'Public bulletin' in prompts[0] and item['status'] == 'review'
    cfg.provider = 'openrouter'
    with pytest.raises(HTTPException) as error:
        threats.explain(db_session, item)
    assert error.value.status_code == 409 and len(prompts) == 1


def test_only_one_automatic_refresh_after_batch_and_none_in_slice(scope, db_session):
    db = db_session
    upload(scope, [{'name': 'jquery', 'version': '2.1.1'}])
    job = VmJob(kind='archive_import', started_by='operator')
    db.add(job)
    db.add(SyncTaskConfig(key=threats.KEY, dependencies=[{'key': 'vm/ref_ghsa/0', 'max_age_minutes': 5}]))
    db.commit()
    threats.ensure_refresh(db)
    assert db.scalar(select(SyncStep.id).limit(1)) is None
    job.status, job.finished_at = 'done', utcnow()
    db.commit()
    threats.ensure_refresh(db)
    threats.ensure_refresh(db)
    first, = db.scalars(select(SyncStep).limit(2))
    assert threats.request_refresh(db) == first.run_id
    assert first.key == threats.KEY and first.dependencies == []
    first.status, first.started_at, first.finished_at = 'done', utcnow(), utcnow()
    db.get(SyncRun, first.run_id).status = 'done'
    db.commit()
    threats.ensure_refresh(db)
    assert list(db.scalars(select(SyncStep.id).limit(3))) == [first.id]
    db.add(VmRefState(name='ghsa', loaded_at=utcnow()))
    db.commit()
    db.info['radar_package'] = 'sample'
    try:
        threats.ensure_refresh(db)
        assert threats.request_refresh(db) is None
        with pytest.raises(HTTPException):
            threats.collect_technologies(db, [NAME])
        assert list(db.scalars(select(SyncStep.id).limit(3))) == [first.id]
    finally:
        db.info.pop('radar_package')
    threats.ensure_refresh(db)
    assert len(list(db.scalars(select(SyncStep.id).limit(3)))) == 2


def test_import_started_after_enqueue_does_not_hold_the_worker(scope, db_session, monkeypatch):
    from api import collector_routes
    db = db_session
    run_id = threats.request_refresh(db)
    job = VmJob(kind='archive_import', started_by='operator')
    db.add(job)
    db.commit()
    monkeypatch.setattr(collector_routes, 'spawn', lambda fn: fn())
    worker.dispatch(db)
    worker.dispatch(db)
    db.expire_all()
    assert db.get(SyncRun, run_id).status == 'failed'
    row = db.scalar(select(SyncStep).where(SyncStep.run_id == run_id).limit(1))
    assert 'VM' not in row.message and 'источников' in row.message
    job.status, job.finished_at = 'done', utcnow()
    db.commit()
    threats.ensure_refresh(db)
    pending = db.scalar(select(SyncStep).where(SyncStep.status == 'queued').limit(1))
    assert pending.key == threats.KEY and pending.run_id != run_id


@pytest.mark.parametrize('success', [True, False])
def test_refresh_dispatch_needs_no_nettrace_and_queue_hides_vm_counts(client_as, db_session, monkeypatch, success):
    from api import collector_routes
    from api.modules.radar import application_service
    url = '/api/settings/sync-runs'
    assert client_as({'radar': 'read'}).post(url, json={'tasks': [TASK]}).status_code == 403
    response = client_as({'radar': 'write'}).post(url, json={'tasks': [TASK]})
    assert response.status_code == 202
    run_id = response.json()['id']
    calls = []

    def refresh(db):
        calls.append(True)
        if not success:
            raise RuntimeError('VM private data')
        return {'private_vm_count': 123}

    monkeypatch.setattr(application_service, 'refresh', refresh)
    monkeypatch.setattr(collector_routes, 'spawn', lambda fn: fn())
    worker.dispatch(db_session)
    worker.dispatch(db_session)
    db_session.expire_all()
    step = db_session.scalar(select(SyncStep).where(SyncStep.run_id == run_id).limit(1))
    assert calls == [True]
    if success:
        assert step.status == 'done' and step.result == {'refreshed': True}
    else:
        assert step.status == 'failed' and 'private' not in step.message and not step.result
    assert db_session.get(SyncRun, run_id).status == step.status
