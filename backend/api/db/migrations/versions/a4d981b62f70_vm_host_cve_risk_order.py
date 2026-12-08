"""Index host findings in the risk order used by VM lists."""
import sqlalchemy as sa
from alembic import op

revision = "a4d981b62f70"
down_revision = "c1f7a4e9b302"
branch_labels = None
depends_on = None

INDEX = "ix_vm_host_cve_risk_risk_raw"


def upgrade() -> None:
    ctx = op.get_context()
    with ctx.autocommit_block():
        if not ctx.as_sql:
            # A concurrent build can commit its catalog entry before Alembic records this revision.
            existing = op.get_bind().execute(sa.text("""
                SELECT i.indisvalid,
                       i.indrelid = 'vm_host_cve'::regclass AND am.amname = 'btree'
                       AND NOT i.indisunique AND i.indpred IS NULL AND i.indnatts = 2
                       AND i.indnkeyatts = 2 AND i.indoption::text = '0 0'
                       AND pg_get_indexdef(i.indexrelid, 1, false) = 'risk'
                       AND pg_get_indexdef(i.indexrelid, 2, false) = 'risk_raw' AS expected
                FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
                JOIN pg_am am ON am.oid = c.relam
                WHERE i.indexrelid = to_regclass(:name)
            """), {"name": INDEX}).one_or_none()
            if existing is not None:
                if not existing.expected:
                    raise RuntimeError(f"Unexpected definition of {INDEX}")
                if existing.indisvalid:
                    return
                op.drop_index(INDEX, table_name="vm_host_cve", postgresql_concurrently=True)
        op.create_index(INDEX, "vm_host_cve", ["risk", "risk_raw"], postgresql_concurrently=True)


def downgrade() -> None:
    with op.get_context().autocommit_block():
        op.drop_index(INDEX, table_name="vm_host_cve", if_exists=True, postgresql_concurrently=True)
