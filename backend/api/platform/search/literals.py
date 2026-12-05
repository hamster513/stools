"""Index complete standardized identifiers and IPv4 networks wherever a permitted document mentions them."""

import ipaddress
import re

from sqlalchemy import text

_CODE = r"(?:cve-[0-9]{4}-[0-9]{4,}|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|ta[0-9]{4}|t[0-9]{4}(?:[.][0-9]{3})?)"
_IPV4 = r"(?:[0-9]{1,3}[.]){3}[0-9]{1,3}(?:/[0-9]{1,2})?"
_PATTERN = rf"\m{_CODE}\M|(?<![0-9.])\m{_IPV4}\M(?![.][0-9])"


def kind(query):
    if re.fullmatch(_CODE, query, re.ASCII):
        return "code"
    if re.fullmatch(_IPV4, query):
        try:
            ipaddress.IPv4Network(query, strict=False)
        except ValueError:
            return None
        return "ipv4"
    return None


def refresh_next(db, keys):
    if not db.scalar(text("SELECT pg_try_advisory_xact_lock(1752461001,-4)")):
        return False
    source = db.execute(
        text("""SELECT source,coalesce(content_at,indexed_at) AS stamp
        FROM stools_search.source WHERE indexed>0 AND source=ANY(:keys)
        AND literal_at IS DISTINCT FROM coalesce(content_at,indexed_at)
        ORDER BY documents,source LIMIT 1"""),
        {"keys": list(keys)},
    ).first()
    if source is None:
        return False
    params = {"s": source.source, "stamp": source.stamp, "expression": _PATTERN}
    related = "lower(d.related)"
    if source.source == "vm.host":
        # This projection already contains a space-separated list of CVE IDs.
        # One compressed posting per CVE keeps millions of host links affordable.
        db.execute(
            text("""CREATE TEMP TABLE vm_codes_next ON COMMIT DROP AS
            SELECT lower(tok) AS token,array_agg(DISTINCT d.key::integer ORDER BY d.key::integer) AS hosts
            FROM stools_search.document d, LATERAL string_to_table(d.related,' ') t(tok)
            WHERE d.source='vm.host' AND tok ~* '^cve-[0-9]{4}-[0-9]{4,}$' GROUP BY lower(tok)""")
        )
        db.execute(text("CREATE UNIQUE INDEX ON pg_temp.vm_codes_next(token)"))
        db.execute(
            text("""INSERT INTO stools_search.vm_host_code AS old SELECT * FROM pg_temp.vm_codes_next
            ON CONFLICT(token) DO UPDATE SET hosts=excluded.hosts WHERE old.hosts<>excluded.hosts""")
        )
        db.execute(
            text("""DELETE FROM stools_search.vm_host_code old WHERE NOT EXISTS(
            SELECT 1 FROM pg_temp.vm_codes_next n WHERE n.token=old.token)""")
        )
        related = """(SELECT lower(string_agg(tok,' ')) FROM string_to_table(d.related,' ') t(tok)
            WHERE tok !~* '^cve-[0-9]{4}-[0-9]{4,}$')"""
    db.execute(
        text(f"""CREATE TEMP TABLE search_literal_next ON COMMIT DROP AS
        SELECT key,token,min(rank)::smallint AS rank,
            CASE WHEN token ~ '^[0-9]+[.]' AND pg_input_is_valid(token,'inet') THEN token::inet END AS ip
        FROM (SELECT d.key,m[1] AS token,CASE WHEN f.r=1 AND m[1]=ANY(d.aliases) THEN 0 ELSE f.r END AS rank
              FROM stools_search.document d CROSS JOIN LATERAL
              (VALUES(1,d.names),(2,lower(d.body)),(3,{related})) f(r,value)
              CROSS JOIN LATERAL regexp_matches(f.value,:expression,'g') m
              WHERE d.source=:s) e GROUP BY key,token"""),
        params,
    )
    db.execute(text("CREATE UNIQUE INDEX ON pg_temp.search_literal_next(token,key)"))
    db.execute(text("ANALYZE pg_temp.search_literal_next"))
    db.execute(
        text("""INSERT INTO stools_search.literal AS l(source,token,key,rank,ip)
        SELECT :s,token,key,rank,ip FROM pg_temp.search_literal_next ON CONFLICT(source,token,key)
        DO UPDATE SET rank=excluded.rank,ip=excluded.ip
        WHERE (l.rank,l.ip) IS DISTINCT FROM (excluded.rank,excluded.ip)"""),
        params,
    )
    db.execute(
        text("""DELETE FROM stools_search.literal l WHERE source=:s AND NOT EXISTS(
        SELECT 1 FROM pg_temp.search_literal_next n WHERE n.token=l.token AND n.key=l.key)"""),
        params,
    )
    db.execute(text("UPDATE stools_search.source SET literal_at=:stamp WHERE source=:s"), params)
    return True


def matches(kind, dated, filters):
    predicate = "l.token=:q" if kind == "code" else "l.ip && CAST(:network AS inet)"
    source = "stools_search.literal l"
    scope = "l.source=ANY(:keys)"
    if dated:
        source += " JOIN stools_search.document d USING(source,key)"
        scope = filters
    if kind == "code":
        group = """SELECT 'vm.host'::text AS source,host::text AS key,3 AS priority
            FROM stools_search.vm_host_code c CROSS JOIN LATERAL unnest(c.hosts) host
            WHERE c.token=:q AND 'vm.host'=ANY(:keys)"""
        if dated:
            group = f"SELECT g.* FROM ({group}) g JOIN stools_search.document d USING(source,key) WHERE {filters}"
        return f"""SELECT source,key,min(priority) priority FROM (
            SELECT l.source,l.key,l.rank priority FROM {source} WHERE {scope} AND {predicate}
            UNION ALL {group}) u GROUP BY source,key"""
    return f"""SELECT l.source,l.key,min(l.rank) priority FROM {source}
        WHERE {scope} AND {predicate} GROUP BY l.source,l.key"""
