from alembic import command
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from api.modules.assets.models import Asset, AssetObservation
from api.timeutil import utcnow
from tests.findings.test_migration_siem import scratch  # noqa: F401


def test_upgrade_preserves_registry_and_existing_schedules(scratch):  # noqa: F811
    engine, cfg = scratch
    before, after = "2af86db9c701", "48c6a39ed710"
    command.upgrade(cfg, before)
    for online in (False, True):
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM platform_schedule WHERE module = 'vm'"))
            conn.execute(text("""INSERT INTO platform_schedule (module,kind,target_id,interval_hours,enabled)
                                 VALUES ('vm','ref_nvd',0,12,:online)"""), {"online": online})
        command.upgrade(cfg, after)
        with engine.connect() as conn:
            assert conn.execute(text("""SELECT enabled, interval_hours, next_run_at IS NOT NULL FROM platform_schedule
                                       WHERE module='vm' AND kind='ref_os-lifecycle' LIMIT 1""")).one() == (online, 24, online)
            assert inspect(conn).has_table("asset_os_lifecycle_alias")
        command.downgrade(cfg, before)
        with engine.connect() as conn:
            assert not inspect(conn).has_table("asset_os_lifecycle_identity")
            assert conn.execute(text("""SELECT kind, interval_hours FROM platform_schedule
                                       WHERE module='vm' LIMIT 2""")).all() == [("ref_nvd", 12)]


def test_missing_version_bootstraps_legacy_assets_without_catalog(scratch):  # noqa: F811
    engine, cfg = scratch
    before, after = "48c6a39ed710", "7e85036c9a42"
    command.upgrade(cfg, before)
    with Session(engine) as db:
        present, blank, old = Asset(name="unmapped"), Asset(name="blank"), Asset(name="merged")
        db.add_all([present, blank, old])
        db.flush()
        old.merged_into = blank.id
        now = utcnow()
        db.add_all([
            AssetObservation(asset_id=present.id, source="vm", source_key="unmapped", os="Linux", seen_at=now,
                             extra={"os_name": "ExampleOS", "os_version": "17.3"}),
            AssetObservation(asset_id=blank.id, source="ad", source_key="retired", os="Debian 12",
                             seen_at=now, gone_at=now),
        ])
        ids = present.id, blank.id, old.id
        db.execute(text("""INSERT INTO asset_os_lifecycle_identity(asset_id,product,key)
                         VALUES (:present,'',''), (:merged,'','')"""), {"present": present.id, "merged": old.id})
        db.commit()
    command.upgrade(cfg, after)
    with engine.connect() as conn:
        rows = dict(conn.execute(text("""SELECT asset_id, version_reported FROM asset_os_lifecycle_identity
                                        ORDER BY asset_id LIMIT 4""")).tuples().all())
        assert rows == {ids[0]: True, ids[1]: False, ids[2]: False}
        assert conn.scalar(text("SELECT count(*) FROM asset_os_lifecycle_release")) == 0
    command.downgrade(cfg, before)
    with engine.connect() as conn:
        assert "version_reported" not in {column["name"] for column in inspect(conn).get_columns("asset_os_lifecycle_identity")}
        assert conn.scalar(text("SELECT count(*) FROM asset_observation")) == 2


def test_rhel_upgrade_preserves_evidence_and_old_contracts(scratch):  # noqa: F811
    engine,cfg=scratch
    command.upgrade(cfg,'7e85036c9a42')
    with Session(engine) as db:
        asset=Asset(name='rhel');db.add(asset);db.flush();aid=asset.id
        db.add(AssetObservation(asset_id=aid,source='vm',source_key='rhel',os='rhel',extra={'os_version':'8.10'},seen_at=utcnow()))
        db.execute(text("INSERT INTO asset_os_lifecycle_identity(asset_id,product,key,version_reported) VALUES (:id,'rhel','8',true)"),{'id':aid})
        db.execute(text("INSERT INTO asset_os_lifecycle_entitlement(asset_id,product,cycle,confirmed,covered_until,verified_at,verified_by) VALUES (:id,'rhel','8',true,'2030-01-01',now(),'analyst')"),{'id':aid})
        db.commit()
    command.upgrade(cfg,'90e7f203ac41')
    with engine.connect() as conn:
        assert conn.scalar(text("SELECT key FROM asset_os_lifecycle_identity WHERE asset_id=:id LIMIT 1"),{'id':aid})=='8.10'
        assert conn.scalar(text("SELECT extra->>'os_version' FROM asset_observation WHERE asset_id=:id LIMIT 1"),{'id':aid})=='8.10'
        assert conn.scalar(text("SELECT cycle FROM asset_os_lifecycle_entitlement WHERE asset_id=:id LIMIT 1"),{'id':aid})=='8'
    command.downgrade(cfg,'7e85036c9a42')
    with engine.connect() as conn:
        assert conn.scalar(text('SELECT count(*) FROM asset_observation'))==1
        assert conn.scalar(text('SELECT count(*) FROM asset_os_lifecycle_entitlement'))==1


def test_release_labels_backfill_only_current_inventory_and_survive_upgrade(scratch):  # noqa: F811
    engine, cfg = scratch
    before, after = "90e7f203ac41", "35c27ae9f6b8"
    command.upgrade(cfg, before)
    with Session(engine) as db:
        host = Asset(name="linux", os="Linux")
        db.add(host)
        db.flush()
        aid = host.id
        now = utcnow()
        db.add_all([
            AssetObservation(asset_id=aid, source="vm", source_key="current", os="Linux", seen_at=now,
                             extra={"os_name": "RHEL", "os_version": "8.10"}),
            AssetObservation(asset_id=aid, source="vm", source_key="retired", os="RHEL 8.8",
                             seen_at=now, gone_at=now),
        ])
        db.execute(text("""INSERT INTO asset_os_lifecycle_identity(asset_id,product,key,version_reported)
                         VALUES (:id,'rhel','8.10',true)"""), {"id": aid})
        db.commit()
    command.upgrade(cfg, after)
    with engine.connect() as conn:
        assert conn.execute(text("""SELECT release_label, product, key FROM asset_os_lifecycle_identity
                                   WHERE asset_id=:id LIMIT 1"""), {"id": aid}).one() == ("RHEL 8.10", "rhel", "8.10")
        assert conn.scalar(text("SELECT os FROM asset WHERE id=:id LIMIT 1"), {"id": aid}) == "Linux"
    command.downgrade(cfg, before)
    with engine.connect() as conn:
        assert "release_label" not in {column["name"] for column in inspect(conn).get_columns("asset_os_lifecycle_identity")}
        assert conn.scalar(text("SELECT count(*) FROM asset_observation")) == 2
