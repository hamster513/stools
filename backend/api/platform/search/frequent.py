"""Precompute ranked posting lists for the most frequent single tokens in this installation."""

from json import dumps

from sqlalchemy import text


def discover(db):
    # Sample the searchable corpus, never analysts' queries. Only one worker refreshes
    # the bounded vocabulary, so arbitrary input cannot grow it or trigger a rebuild.
    due = db.scalar(
        text("""INSERT INTO stools_search.vocabulary(id, checked) VALUES (1,now())
        ON CONFLICT(id) DO UPDATE SET checked=excluded.checked
        WHERE stools_search.vocabulary.checked < now()-interval '1 day' RETURNING id""")
    )
    if not due:
        return
    db.execute(
        text("""
        CREATE TEMP TABLE common_terms ON COMMIT DROP AS
        WITH sample AS MATERIALIZED (
            SELECT source,names,words,relation_words FROM stools_search.document
            TABLESAMPLE SYSTEM (0.7) REPEATABLE (17)
        ), words AS (
            SELECT term,count(*) AS df FROM sample,
                unnest(tsvector_to_array(words || relation_words)) t(term)
            WHERE term ~ '^[[:alnum:]][[:alnum:]-]{0,39}$' GROUP BY term HAVING count(*) >= 4
        ), labels AS (
            SELECT source,term,count(*) AS n FROM sample,
                unnest(tsvector_to_array(to_tsvector('simple',names))) t(term)
            WHERE term ~ '^[[:alnum:]][[:alnum:]-]{0,39}$' GROUP BY source,term
        ), ranked AS (
            SELECT term,n,dense_rank() OVER (PARTITION BY source ORDER BY n DESC) AS r
            FROM labels WHERE n>=2
        ), combined AS (
            SELECT w.term,w.df,coalesce(sum(n),0)::bigint AS names,min(r) AS module_rank
            FROM words w LEFT JOIN ranked USING(term) GROUP BY w.term,w.df
        ), ordered AS (
            SELECT *,rank() OVER (ORDER BY df DESC) AS text_rank,
                     rank() OVER (ORDER BY names DESC) AS name_rank FROM combined
        )
        , general AS (
            SELECT term,(df+names*4)::bigint AS frequency FROM ordered
            WHERE text_rank<=160 OR name_rank<=300 OR module_rank<=24
            ORDER BY frequency DESC,term LIMIT 768
        ), products AS (
            SELECT a.term,count(*) AS uses FROM stools_search.document d,unnest(d.aliases) a(term)
            WHERE d.source IN ('asset-software','vm.product','vm.installed-package')
                AND a.term ~ '^[[:alnum:]][[:alnum:]-]{0,39}$' AND a.term ~ '[[:alpha:]]'
            GROUP BY a.term HAVING count(*)>=8
        ), named AS (
            SELECT p.term, p.uses*4 AS frequency FROM products p LEFT JOIN words w ON w.term=p.term
            WHERE p.uses>=32 OR w.df>=4 ORDER BY p.uses DESC,p.term LIMIT 1024
        )
        SELECT term,max(frequency)::bigint AS frequency FROM (
            SELECT * FROM general UNION ALL SELECT * FROM named) chosen GROUP BY term
    """)
    )
    db.execute(
        text("""INSERT INTO stools_search.frequent(term,frequency)
        SELECT term,frequency FROM pg_temp.common_terms ON CONFLICT(term)
        DO UPDATE SET frequency=excluded.frequency""")
    )
    db.execute(
        text("""DELETE FROM stools_search.frequent f WHERE NOT EXISTS
        (SELECT 1 FROM pg_temp.common_terms c WHERE c.term=f.term)""")
    )


def refresh_one(db, source_keys, *, discover_terms=True):
    if not db.scalar(text("SELECT pg_try_advisory_xact_lock(1752461001,-3)")):
        return False
    if discover_terms:
        discover(db)
    stamp = db.scalar(
        text("""SELECT coalesce(jsonb_object_agg(source,
        (extract(epoch FROM coalesce(content_at,indexed_at))*1000000)::bigint),'{}') FROM stools_search.source
        WHERE indexed>0 AND source=ANY(:keys)"""),
        {"keys": list(source_keys)},
    )
    if not stamp:
        return False
    # Generation stamps make previous postings unavailable immediately after an
    # import. Refresh only the projections whose search documents actually changed.

    row = db.execute(
        text("""SELECT term,stamp FROM stools_search.frequent WHERE stamp<>CAST(:stamp AS jsonb)
        ORDER BY frequency DESC,term LIMIT 1"""),
        {"stamp": dumps(stamp)},
    ).first()
    if row is None:
        return False
    changed = [k for k in stamp if stamp[k] != row.stamp.get(k)]
    removed = [k for k in row.stamp if k not in stamp]
    params = {"q": row.term, "keys": changed, "remove": changed + removed, "stamp": dumps(stamp)}
    db.execute(
        text("DELETE FROM stools_search.posting WHERE term=:q AND source=ANY(:remove)"), params
    )
    if changed:
        exact = "aliases @> ARRAY[CAST(:q AS text)]"
        name = "names LIKE :pattern" if len(row.term) >= 3 else "left(names,96) LIKE :pattern"
        params["pattern"] = "%" + row.term + "%" if len(row.term) >= 3 else row.term + "%"
        direct = "words @@ plainto_tsquery('simple',:q)"
        related = "relation_words @@ plainto_tsquery('simple',:q)"
        db.execute(
            text(f"""INSERT INTO stools_search.posting(term,source,rank,documents,keys)
            SELECT :q,source,rank,count(*),array_agg(key ORDER BY key) FROM (
                SELECT source,key,CASE WHEN {exact} THEN 0 WHEN {name} THEN 1
                    WHEN {direct} THEN 2 ELSE 3 END AS rank FROM stools_search.document
                WHERE source=ANY(:keys) AND ({exact} OR {name} OR {direct} OR {related})
            ) d GROUP BY source,rank"""),
            params,
        )
    db.execute(
        text("UPDATE stools_search.frequent SET stamp=CAST(:stamp AS jsonb) WHERE term=:q"), params
    )
    return True


def counts(db, params):
    return dict(
        db.execute(
            text("""SELECT source,sum(documents)::bigint FROM stools_search.posting
        WHERE term=:q AND source=ANY(:keys) GROUP BY source"""),
            params,
        ).all()
    )


PAGE_SQL = """
    WITH groups AS (
        SELECT source,rank,documents,coalesce(sum(documents) OVER (ORDER BY rank,source
            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING),0)::bigint AS preceding
        FROM stools_search.posting WHERE term=:q AND source=ANY(:keys)
    ) SELECT g.source,unnest(p.keys[greatest(1,1+:offset-g.preceding)::int:
                       least(g.documents,:endpos-g.preceding)::int]) AS key,g.rank AS priority
        FROM groups g JOIN stools_search.posting p ON p.term=:q AND p.source=g.source AND p.rank=g.rank
        WHERE g.preceding<:endpos AND g.preceding+g.documents>:offset
"""
