"""Transactional PostgreSQL search index and durable import invalidations."""

from alembic import op

revision = "9c8d4fe206ab"
down_revision = "8b7e234ca012"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.execute("CREATE SCHEMA IF NOT EXISTS stools_search")
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.source (
            source text PRIMARY KEY, signature text NOT NULL, wanted bigint NOT NULL DEFAULT 1,
            indexed bigint NOT NULL DEFAULT 0, indexed_at timestamptz, retry_at timestamptz,
            failed boolean NOT NULL DEFAULT false, missing integer NOT NULL DEFAULT 0,
            documents bigint NOT NULL DEFAULT 0
        )
    """)
    op.execute("ALTER TABLE stools_search.source ADD COLUMN IF NOT EXISTS content_at timestamptz")
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.document (
            source text NOT NULL, key text NOT NULL, title text NOT NULL, names text NOT NULL,
            aliases text[] NOT NULL, body text NOT NULL, related text NOT NULL,
            href text, entity_id text, observed_at timestamptz, historical boolean NOT NULL,
            words tsvector NOT NULL, relation_words tsvector NOT NULL,
            PRIMARY KEY (source, key)
        )
    """)
    for name, clause in (
        ("direct_words", "USING gin (words)"),
        ("related_words", "USING gin (relation_words)"),
        ("identifier", "USING gin (aliases)"),
        ("names_trgm", "USING gin (names gin_trgm_ops)"),
        ("event_date", "(observed_at) WHERE observed_at IS NOT NULL"),
        ("name_prefix", "(left(names,96) text_pattern_ops)"),
    ):
        op.execute(f"CREATE INDEX IF NOT EXISTS {name} ON stools_search.document {clause}")
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.vocabulary (
            id integer PRIMARY KEY, checked timestamptz NOT NULL)
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.frequent (
            term text PRIMARY KEY, frequency bigint NOT NULL, stamp jsonb NOT NULL DEFAULT '{}')
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.posting (
            term text NOT NULL REFERENCES stools_search.frequent(term) ON DELETE CASCADE,
            source text NOT NULL, rank integer NOT NULL, documents bigint NOT NULL,
            keys text[] NOT NULL, PRIMARY KEY(term,source,rank))
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.address (
            address inet NOT NULL, source text NOT NULL, key text NOT NULL, PRIMARY KEY(source,key,address)
        )
    """)
    op.execute("ALTER TABLE stools_search.source ADD COLUMN IF NOT EXISTS literal_at timestamptz")
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.vm_host_code (
            token text PRIMARY KEY, hosts integer[] NOT NULL)
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.literal (
            source text NOT NULL, token text NOT NULL, key text NOT NULL, rank smallint NOT NULL,
            ip inet, PRIMARY KEY(source,token,key))
    """)
    op.execute(
        "CREATE INDEX IF NOT EXISTS literal_token ON stools_search.literal(token,rank,source,key)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS literal_network ON stools_search.literal USING gist(ip inet_ops) WHERE ip IS NOT NULL"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ip_network ON stools_search.address USING gist(address inet_ops)"
    )
    op.execute("""
        CREATE TABLE IF NOT EXISTS stools_search.change (
            tx bigint NOT NULL, relation name NOT NULL, PRIMARY KEY(tx,relation)
        )
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION stools_search.changed() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            INSERT INTO stools_search.change VALUES (txid_current(), TG_TABLE_NAME) ON CONFLICT DO NOTHING;
            RETURN NULL;
        END $$
    """)


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP SCHEMA IF EXISTS stools_search CASCADE")
