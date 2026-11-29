"""Prepare software catalogue and snapshot history counts at import."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql as pg

revision = "f01c5d9748ab"
down_revision = "e92f1ba346ca"
branch_labels = None
depends_on = None


def create_history_function(module, scope):
    # Simultaneous snapshots have the same strictly earlier predecessor.
    op.execute(f"""
        CREATE FUNCTION stools_{module}_history_counts(p_snapshot_id integer) RETURNS jsonb
        LANGUAGE sql STABLE AS $$
        WITH previous AS (
            SELECT p.id FROM {module}_snapshot p JOIN {module}_snapshot s ON p.{scope} = s.{scope}
            WHERE s.id = p_snapshot_id AND p.collected_at < s.collected_at
            ORDER BY p.collected_at DESC, p.id DESC LIMIT 1
        ), current_findings AS MATERIALIZED (
            SELECT key, severity FROM {module}_finding WHERE snapshot_id = p_snapshot_id
        ), previous_findings AS MATERIALIZED (
            SELECT f.key FROM {module}_finding f JOIN previous ON previous.id = f.snapshot_id
        )
        SELECT jsonb_build_object(
            'previous_id', (SELECT id FROM previous),
            'by_severity', COALESCE((SELECT jsonb_object_agg(severity, n) FROM (
                SELECT severity, count(*) AS n FROM current_findings GROUP BY severity
            ) AS counts), '{{}}'::jsonb),
            'new', CASE WHEN EXISTS (SELECT 1 FROM previous) THEN (
                SELECT count(*) FROM (SELECT key FROM current_findings EXCEPT SELECT key FROM previous_findings) AS added
            ) END,
            'fixed', CASE WHEN EXISTS (SELECT 1 FROM previous) THEN (
                SELECT count(*) FROM previous_findings p WHERE NOT EXISTS (
                    SELECT 1 FROM current_findings c WHERE c.key = p.key
                )
            ) END
        )
        $$
    """)


def upgrade():
    for module, scope in (("ad", "domain_id"), ("ksc", "server_id")):
        op.add_column(f"{module}_snapshot", sa.Column("history_counts", pg.JSONB()))
        create_history_function(module, scope)
        op.execute(f"UPDATE {module}_snapshot SET history_counts = stools_{module}_history_counts(id)")

    op.add_column("ksc_snapshot", sa.Column("catalog_inventory_count", sa.Integer(), nullable=False, server_default="0"))
    op.create_table(
        "ksc_software_catalog_version",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("snapshot_id", sa.Integer(), sa.ForeignKey("ksc_snapshot.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vendor_key", sa.Text(), nullable=False),
        sa.Column("product_key", sa.Text(), nullable=False),
        sa.Column("version", sa.Text(), nullable=False),
        sa.Column("publisher", sa.Text(), nullable=False),
        sa.Column("search_terms", pg.ARRAY(sa.Text()), nullable=False),
        sa.Column("host_ids", pg.ARRAY(sa.Integer()), nullable=False),
    )
    op.create_index("ix_ksc_catalog_snapshot_product", "ksc_software_catalog_version", ["snapshot_id", "product_key", "vendor_key"])
    op.execute(r"""
        CREATE FUNCTION stools_refresh_software_catalog(p_snapshot_id integer) RETURNS void LANGUAGE plpgsql AS $$
        BEGIN
            DELETE FROM ksc_software_catalog_version WHERE snapshot_id = p_snapshot_id;
            INSERT INTO ksc_software_catalog_version
                (snapshot_id, vendor_key, product_key, version, publisher, search_terms, host_ids)
            SELECT p_snapshot_id, s.vendor_key, COALESCE(NULLIF(s.product_key, ''), '@unnamed:' || s.id),
                   btrim(s.version, E' \t\r\n'), min(s.publisher),
                   array_agg(DISTINCT s.name) || array_agg(DISTINCT s.publisher), array_agg(DISTINCT h.id)
            FROM ksc_software_inventory i
            JOIN ksc_software s ON s.inventory_id = i.id
            JOIN ksc_host h ON h.snapshot_id = i.snapshot_id AND h.host_id = i.host_id
            WHERE i.snapshot_id = p_snapshot_id AND i.status = 'complete'
            GROUP BY 2, 3, 4;
            UPDATE ksc_snapshot SET catalog_inventory_count = (
                SELECT count(*) FROM ksc_software_inventory WHERE snapshot_id = p_snapshot_id AND status = 'complete'
            ) WHERE id = p_snapshot_id;
        END
        $$
    """)
    # Historical snapshots can become current after a deletion, even without the source file.
    op.execute("SELECT stools_refresh_software_catalog(id) FROM ksc_snapshot")
    op.execute("ANALYZE ksc_software_catalog_version")


def downgrade():
    op.execute("DROP FUNCTION stools_refresh_software_catalog(integer)")
    op.drop_table("ksc_software_catalog_version")
    op.drop_column("ksc_snapshot", "catalog_inventory_count")
    for module in ("ksc", "ad"):
        op.execute(f"DROP FUNCTION stools_{module}_history_counts(integer)")
        op.drop_column(f"{module}_snapshot", "history_counts")
