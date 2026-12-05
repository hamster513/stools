"""Transactionally publish source projections and consume committed import changes."""

import logging
import threading
from pathlib import Path

from sqlalchemy import text

from .catalog import BY_KEY, SOURCES, signature
from .source_types import FileGap, Source

log = logging.getLogger(__name__)
_LOCK = 1936647212

_FIELDS = {
    "key": ("text", None),
    "title": ("text", None),
    "aliases": ("text[]", "'{}'"),
    "body": ("text", "''"),
    "related": ("text", "''"),
    "href": ("text", "NULL"),
    "entity_id": ("text", "NULL"),
    "observed_at": ("timestamptz", "NULL"),
    "historical": ("boolean", "false"),
}


def _cursor(db):
    return db.connection().connection.driver_connection.cursor()


def configure(db):
    """Register triggers before the first scan. A committed import cannot fall in between."""
    if not db.scalar(text("SELECT pg_try_advisory_xact_lock(:lock, -1)"), {"lock": _LOCK}):
        return False
    watched = sorted({t for source in SOURCES for t in source.tables})
    installed = set(
        db.scalars(
            text("""
        SELECT c.relname FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE t.tgname='stools_search_change' AND NOT t.tgisinternal AND n.nspname='public'
    """)
        )
    )
    db.execute(text("SET LOCAL lock_timeout='3s'"))
    with _cursor(db) as cur:
        for table in sorted(set(watched) - installed):
            cur.execute(
                f"CREATE TRIGGER stools_search_change AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE "
                f'ON public."{table}" FOR EACH STATEMENT EXECUTE FUNCTION stools_search.changed()'
            )
    for source in SOURCES:
        db.execute(
            text("""
            INSERT INTO stools_search.source(source,signature) VALUES (:k,:sig)
            ON CONFLICT(source) DO UPDATE SET signature=excluded.signature,
                wanted=stools_search.source.wanted+1,indexed=0,retry_at=NULL,failed=false
            WHERE stools_search.source.signature<>excluded.signature
        """),
            {"k": source.key, "sig": signature(source)},
        )
    return True


def collect_changes(db):
    # DELETE RETURNING only drains visible rows. Rolled-back imports never enqueue work.
    if not db.scalar(text("SELECT pg_try_advisory_xact_lock(:lock, -2)"), {"lock": _LOCK}):
        return
    changed = set(db.scalars(text("DELETE FROM stools_search.change RETURNING relation")))
    keys = [s.key for s in SOURCES if changed.intersection(s.tables)]
    if keys:
        db.execute(
            text("""UPDATE stools_search.source SET wanted=wanted+1, retry_at=NULL
            WHERE source=ANY(:keys)"""),
            {"keys": keys},
        )


def _input(db, source: Source, data_dir: Path):
    missing = 0
    with _cursor(db) as cur:
        if source.loader:
            columns = ", ".join(f'"{name}" {typ}' for name, (typ, _) in _FIELDS.items())
            cur.execute(f"CREATE TEMP TABLE search_input ({columns}) ON COMMIT DROP")
            # File readers may run SQL using the same Session. Buffer COPY in small batches
            # so the connection is free while each next batch is being assembled.
            batch = []

            def flush():
                with cur.copy("COPY pg_temp.search_input FROM STDIN") as copy:
                    for row in batch:
                        copy.write_row(row)
                batch.clear()

            for record in source.loader(db, data_dir):
                if isinstance(record, FileGap):
                    missing += 1
                    continue
                batch.append(tuple(record.get(field) for field in _FIELDS))
                if len(batch) == 1000:
                    flush()
            if batch:
                flush()
            query = "SELECT * FROM pg_temp.search_input"
        else:
            query = source.sql.strip().rstrip(";")
        cur.execute(f"SELECT * FROM ({query}) AS src LIMIT 0")
        fields = {col.name for col in cur.description}
        if fields - _FIELDS.keys() or not {"key", "title"} <= fields:
            raise ValueError(f"Invalid projection for {source.key}: {sorted(fields)}")
        values = []
        for name, (kind, default) in _FIELDS.items():
            expression = f'src."{name}"' if name in fields else default
            values.append(f'({expression})::{kind} AS "{name}"')
        return f"SELECT {', '.join(values)} FROM ({query}) AS src", missing


def rebuild(db, source: Source, data_dir: Path):
    """MVCC keeps the old index searchable until inserts, removals and watermark commit."""
    if not db.scalar(
        text("SELECT pg_try_advisory_xact_lock(:lock,hashtext(:key))"),
        {"lock": _LOCK, "key": source.key},
    ):
        return False
    generation = db.scalar(
        text("""
        SELECT wanted FROM stools_search.source WHERE source=:key AND wanted<>indexed
    """),
        {"key": source.key},
    )
    if generation is None:
        return False
    query, missing = _input(db, source, data_dir)
    with _cursor(db) as cur:
        cur.execute(f"""
            CREATE TEMP TABLE search_next ON COMMIT DROP AS
            SELECT key, title, lower(concat_ws(' ',title,array_to_string(aliases,' '))) AS names,
                ARRAY(SELECT DISTINCT lower(trim(a)) FROM unnest(array_prepend(title,aliases)) AS a
                      WHERE a IS NOT NULL AND trim(a)<>'' ORDER BY 1) AS aliases,
                coalesce(body,'') AS body,coalesce(related,'') AS related,
                href,entity_id,observed_at,coalesce(historical,false) AS historical
            FROM ({query}) AS r
        """)
        cur.execute("ALTER TABLE pg_temp.search_next ADD PRIMARY KEY (key)")
        cur.execute("ANALYZE pg_temp.search_next")
        cur.execute(
            """
            INSERT INTO stools_search.document AS d
            SELECT %s,n.*,strip(to_tsvector('simple',concat_ws(' ',n.names,n.body))),
                            strip(to_tsvector('simple',n.related))
            FROM pg_temp.search_next n
            WHERE NOT EXISTS (
                SELECT 1 FROM stools_search.document old WHERE old.source=%s AND old.key=n.key
                AND (old.title,old.names,old.aliases,old.body,old.related,old.href,old.entity_id,old.observed_at,old.historical)
                    IS NOT DISTINCT FROM (n.title,n.names,n.aliases,n.body,n.related,n.href,n.entity_id,n.observed_at,n.historical))
            ON CONFLICT(source,key) DO UPDATE SET
                (title,names,aliases,body,related,href,entity_id,observed_at,historical,words,relation_words)=
                (excluded.title,excluded.names,excluded.aliases,excluded.body,excluded.related,excluded.href,
                 excluded.entity_id,excluded.observed_at,excluded.historical,excluded.words,excluded.relation_words)
            WHERE (d.title,d.names,d.aliases,d.body,d.related,d.href,d.entity_id,d.observed_at,d.historical)
                IS DISTINCT FROM (excluded.title,excluded.names,excluded.aliases,excluded.body,excluded.related,
                                  excluded.href,excluded.entity_id,excluded.observed_at,excluded.historical)
        """,
            (source.key, source.key),
        )
        changed = cur.rowcount > 0
        cur.execute(
            """DELETE FROM stools_search.document d WHERE d.source=%s AND NOT EXISTS
            (SELECT 1 FROM pg_temp.search_next n WHERE n.key=d.key)""",
            (source.key,),
        )
        changed = changed or cur.rowcount > 0
        cur.execute("""CREATE TEMP TABLE search_next_ip ON COMMIT DROP AS
            SELECT DISTINCT n.key,a::inet AS address FROM pg_temp.search_next n, unnest(n.aliases) a
            WHERE (a ~ '^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+(/[0-9]+)?$' OR position(':' in a)>0)
              AND pg_input_is_valid(a,'inet')""")
        cur.execute("CREATE UNIQUE INDEX ON pg_temp.search_next_ip(key,address)")
        cur.execute("ANALYZE pg_temp.search_next_ip")
        cur.execute(
            """INSERT INTO stools_search.address(source,key,address)
                       SELECT %s,key,address FROM pg_temp.search_next_ip ON CONFLICT DO NOTHING""",
            (source.key,),
        )
        cur.execute(
            """DELETE FROM stools_search.address a WHERE a.source=%s AND NOT EXISTS
                       (SELECT 1 FROM pg_temp.search_next_ip n WHERE n.key=a.key AND n.address=a.address)""",
            (source.key,),
        )
        cur.execute(
            """UPDATE stools_search.source SET indexed=%s,indexed_at=clock_timestamp(),retry_at=NULL,
            content_at=CASE WHEN %s THEN clock_timestamp() ELSE coalesce(content_at,indexed_at,clock_timestamp()) END,
            failed=false,missing=%s,documents=(SELECT count(*) FROM pg_temp.search_next)
            WHERE source=%s""",
            (generation, changed, missing, source.key),
        )
    return True


def process_one(factory, data_dir, *, only=None):
    with factory.begin() as db:
        collect_changes(db)
        db.execute(
            text("""UPDATE stools_search.source SET wanted=wanted+1
            WHERE missing>0 AND wanted=indexed AND indexed_at<now()-interval '6 hours'""")
        )
        key = db.scalar(
            text("""SELECT source FROM stools_search.source WHERE wanted<>indexed
            AND source=ANY(:keys) AND (retry_at IS NULL OR retry_at<=now())
            ORDER BY indexed_at NULLS FIRST, source LIMIT 1"""),
            {"keys": list(only or BY_KEY)},
        )
    if not key:
        return False
    try:
        with factory.begin() as db:
            return rebuild(db, BY_KEY[key], data_dir)
    except Exception as exc:  # noqa: BLE001 - isolate a failed source and retry it
        # Database exceptions may contain a value taken from an indexed object.
        log.error("Search index source %s failed (%s)", key, type(exc).__name__)
        with factory.begin() as db:
            db.execute(
                text("""UPDATE stools_search.source SET failed=true,retry_at=now()+interval '1 minute'
                WHERE source=:key"""),
                {"key": key},
            )
        return True


def start(factory, data_dir):
    stop = threading.Event()

    def loop():
        configured = False
        while not stop.is_set():
            try:
                if not configured:
                    with factory.begin() as db:
                        if db.get_bind().dialect.name != "postgresql":
                            return
                        configured = configure(db)
                    if configured:
                        from api.modules.attack.services.attack_bundle import ensure_bundle

                        with factory() as seed:
                            ensure_bundle(seed)
                    if not configured:
                        stop.wait(2)
                        continue
                if not process_one(factory, data_dir):
                    from .frequent import refresh_one
                    from .literals import refresh_next

                    with factory.begin() as db:
                        refreshed = refresh_next(db, BY_KEY) or refresh_one(db, BY_KEY)
                    if not refreshed:
                        stop.wait(3)
            except Exception as exc:  # noqa: BLE001 - keep the background worker alive
                log.warning("Search index worker will retry (%s)", type(exc).__name__)
                stop.wait(10)

    thread = threading.Thread(target=loop, name="stools-search-index", daemon=True)
    thread.start()

    def shutdown():
        stop.set()
        thread.join(timeout=3)

    return shutdown
