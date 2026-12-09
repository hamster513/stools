import datetime as dt
import pytest
from sqlalchemy import select
from api.modules.assets.core.matching import Observed
from api.modules.assets.models import LifecycleIdentity
from api.modules.assets.services.assets import apply_observation
from api.modules.assets.services.os_lifecycle import lifecycle_detail, set_entitlement, ids_for_status
from api.modules.assets.services.os_lifecycle_backfill import backfill_os_identities
from api.modules.assets.services.os_lifecycle_catalog import apply_catalog
from api.modules.vm.core.rhel_lifecycle import enrich_rhel
from tests.vm.test_rhel_lifecycle import documents, majors


def catalog(db):
    rows = enrich_rhel(majors(), *documents(), dt.date(2025,6,1))
    apply_catalog(db, {'schema_version':1,'generated_at':'2026-01-01T00:00:00Z', 'sources':[
        {'id':'rhel','source_url':'https://endoflife.date/api/v1/products/rhel','records':rows,'error':None}]})


def host(db, name, version=None):
    a,_ = apply_observation(db, Observed('vm', name, name=name, os='rhel', extra={'os_version': version} if version else {}))
    db.flush()
    return a


def test_rhel_matching_reasons_programs_and_list_agree(db_session):
    db=db_session
    missing, major, final, minor = [host(db,n,v) for n,v in [('missing',None),('major','8'),('final','8.10'),('minor','8.8')]]
    day=dt.date(2026,1,1)
    assert lifecycle_detail(db, missing.id, day)['reason_code']=='version_missing'
    assert lifecycle_detail(db, final.id, day)['reason_code']=='catalog_unavailable'
    catalog(db)
    assert lifecycle_detail(db, major.id, day)['reason_code']=='minor_missing'
    assert lifecycle_detail(db, final.id, day)['status']=='supported'
    assert lifecycle_detail(db, minor.id, day)['reason_code']=='subscription_unverified'
    with pytest.raises(ValueError, match='Выберите программу'):
        set_entitlement(db, minor.id, 'rhel','8.8', True, dt.date(2026,5,1),'analyst')
    with pytest.raises(ValueError, match='пределы выбранной'):
        set_entitlement(db, minor.id, 'rhel','8.8', True, dt.date(2026,5,1),'analyst','eus')
    set_entitlement(db, minor.id, 'rhel','8.8', True, dt.date(2027,5,31),'analyst','e4s')
    assert lifecycle_detail(db, minor.id, day)['status']=='limited'
    assert minor.id in db.scalars(ids_for_status(['limited'],day)).all()
    set_entitlement(db, minor.id, 'rhel','8.8', False, None,'analyst')
    assert lifecycle_detail(db, minor.id, day)['status']=='eol'
    set_entitlement(db, minor.id, 'rhel','8.8', True, dt.date(2025,5,31),'analyst','eus')
    assert lifecycle_detail(db, minor.id, day)['reason_code']=='subscription_expired'


def test_rebuild_corrects_old_major_keys_without_changing_observations(db_session):
    db=db_session
    a=host(db,'old-key','8.10')
    db.execute(LifecycleIdentity.__table__.update().where(LifecycleIdentity.asset_id==a.id).values(product='rhel',key='8'))
    backfill_os_identities(db.connection(), rebuild=True)
    db.expire_all()
    assert db.get(LifecycleIdentity,a.id).key=='8.10'


def test_unknown_release_and_failed_catalog_have_specific_reasons(db_session):
    db=db_session;a=host(db,'future','8.99');catalog(db)
    data=lifecycle_detail(db,a.id)
    assert data['reason_code']=='release_missing' and '8.99' in data['reason']
    assert data['identified_release']=='8.99'


def test_removed_program_or_shortened_vendor_window_invalidates_confirmation(db_session):
    from api.modules.assets.models import LifecycleRelease
    db=db_session;a=host(db,'subscription','8.8');catalog(db)
    set_entitlement(db,a.id,'rhel','8.8',True,dt.date(2027,5,31),'analyst','e4s')
    record=db.get(LifecycleRelease,('rhel','8.8'))
    record.support_options={**record.support_options,'e4s':{'until':'2026-05-31','source_url':'https://access.redhat.com/support/policy/updates/errata_legacy'}}
    db.flush()
    assert lifecycle_detail(db,a.id,dt.date(2026,1,1))['reason_code']=='program_unverified'
