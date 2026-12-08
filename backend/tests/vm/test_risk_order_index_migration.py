"""The concurrent build can be retried after interruption without losing the old index."""
import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from tests.api.test_access_migration import scratch  # noqa: F401

BEFORE = "c1f7a4e9b302"
AFTER = "a4d981b62f70"
INDEX = "ix_vm_host_cve_risk_risk_raw"


def _index(engine):
    with engine.connect() as conn:
        return conn.execute(text("""
            SELECT indexrelid::oid, indisvalid, indisready,
                   pg_get_indexdef(indexrelid, 1, true), pg_get_indexdef(indexrelid, 2, true)
            FROM pg_index WHERE indexrelid = to_regclass(:name)
        """), {"name": INDEX}).one_or_none()


def test_risk_index_upgrade_retry_and_downgrade(scratch):  # noqa: F811
    engine, cfg = scratch
    command.upgrade(cfg, BEFORE)
    command.upgrade(cfg, AFTER)
    index = _index(engine)
    assert index is not None and index[1:] == (True, True, "risk", "risk_raw")

    # Simulate interruption after CREATE INDEX committed but before the version was saved.
    command.stamp(cfg, BEFORE)
    command.upgrade(cfg, AFTER)
    assert _index(engine) == index

    command.downgrade(cfg, BEFORE)
    assert _index(engine) is None
    with engine.connect() as conn:
        assert conn.scalar(text("SELECT to_regclass('ix_vm_host_cve_risk') IS NOT NULL"))

    # A writer makes the concurrent build time out after it has registered an invalid index.
    with engine.begin() as writer, engine.connect().execution_options(isolation_level="AUTOCOMMIT") as builder:
        writer.exec_driver_sql("LOCK TABLE vm_host_cve IN ROW EXCLUSIVE MODE")
        builder.exec_driver_sql("SET lock_timeout = '500ms'")
        try:
            with pytest.raises(OperationalError, match="lock timeout"):
                builder.exec_driver_sql(f"CREATE INDEX CONCURRENTLY {INDEX} ON vm_host_cve (risk, risk_raw)")
        finally:
            builder.exec_driver_sql("RESET lock_timeout")
    invalid = _index(engine)
    assert invalid is not None and not invalid.indisvalid
    command.upgrade(cfg, AFTER)
    repaired = _index(engine)
    assert repaired is not None and repaired[1:] == (True, True, "risk", "risk_raw")


@pytest.mark.parametrize("revisions", [(AFTER,), ("f93be41d6720",), (AFTER, "f93be41d6720")])
def test_merge_preserves_both_existing_schema_branches(scratch, revisions):
    engine, cfg = scratch
    for revision in revisions:
        command.upgrade(cfg, revision)

    objects = text("SELECT to_regclass('ix_vm_host_cve_risk_risk_raw')::oid, "
                   "to_regclass('asset_external_scan_result')::oid")
    versions = text("SELECT version_num FROM alembic_version ORDER BY version_num")
    with engine.connect() as conn:
        assert set(conn.scalars(versions)) == set(revisions)
        before = conn.execute(objects).one()

    command.upgrade(cfg, "2af86db9c701")
    with engine.connect() as conn:
        assert list(conn.scalars(versions)) == ["2af86db9c701"]
        after = conn.execute(objects).one()
        assert all(after)
        assert all(old is None or old == new for old, new in zip(before, after))
