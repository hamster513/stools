"""Permission-filtered global search. The HTTP request never opens module archives."""

import ipaddress
import re
from datetime import date, datetime
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import text
from sqlalchemy.orm import Session

from api.platform.services.access import allows

from . import frequent, literals
from .catalog import SOURCES, signature
from .index_worker import _LOCK


class IndexQuery(BaseModel):
    query: str = Field(min_length=1, max_length=255)
    source: str | None = Field(default=None, max_length=100)
    offset: int = Field(default=0, ge=0, le=2147483647)
    limit: int = Field(default=20, ge=1, le=100)
    summary: bool = False
    history: Literal["all", "current", "archive"] = "all"
    since: date | None = None
    until: date | None = None

    @model_validator(mode="after")
    def valid_search(self):
        self.query = self.query.strip()
        if not self.query or any(ord(ch) < 32 for ch in self.query):
            raise ValueError("Введите строку поиска без управляющих символов")
        if self.since and self.until and self.until < self.since:
            raise ValueError("Конец периода должен быть не раньше начала")
        return self


class Hit(BaseModel):
    source: str
    area: str
    label: str
    key: str
    title: str
    reason: Literal["exact", "name", "text", "related"]
    snippet: str
    href: str | None
    entity_id: str | None
    observed_at: datetime | None
    historical: bool


class IndexSource(BaseModel):
    source: str
    area: str
    label: str
    status: Literal["ready", "pending", "indexing", "partial", "error"]
    indexed_at: datetime | None = None
    count: int | None = None
    missing: int = 0


class IndexResult(BaseModel):
    items: list[Hit]
    sources: list[IndexSource]
    has_more: bool = False
    total: int | None = None


def _scope(db, access, query=None):
    visible = {
        s.key: s
        for s in SOURCES
        if allows(access, s.area, s.level)
        and all(allows(access, area, "read") for area in s.requires)
    }
    if not visible:
        return [], [], set(), set()
    meta = {
        r.source: r
        for r in db.execute(
            text("""
        WITH state AS MATERIALIZED (
            SELECT coalesce(array_agg(DISTINCT relation::text),'{}') AS dirty,
                set_config('plan_cache_mode','force_custom_plan',true),set_config('work_mem','16MB',true)
            FROM stools_search.change
        ), locks AS MATERIALIZED (
            SELECT DISTINCT objid FROM pg_locks WHERE locktype='advisory' AND granted AND classid=:lock
            AND objsubid=2 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
        )
        SELECT s.*, state.dirty, l.objid IS NOT NULL AS building,
            s.literal_at=coalesce(s.content_at,s.indexed_at) AS literal_ready,
            (f.stamp->>s.source)::bigint=(extract(epoch FROM coalesce(s.content_at,s.indexed_at))*1000000)::bigint AS frequent_ready
        FROM stools_search.source s CROSS JOIN state
        LEFT JOIN locks l ON l.objid=(hashtext(s.source)::bigint & 4294967295)::oid
        LEFT JOIN stools_search.frequent f ON f.term=:q WHERE s.source=ANY(:visible)
    """),
            {"visible": list(visible), "lock": _LOCK, "q": query},
        )
    }
    dirty = set(next(iter(meta.values())).dirty) if meta else set()
    prepared = set()
    literal_ready = set()
    result, searchable = [], []
    for key, spec in visible.items():
        row = meta.get(key)
        state = "pending"
        if row and row.signature == signature(spec):
            if row.indexed:
                searchable.append(key)
                if row.frequent_ready:
                    prepared.add(key)
                if row.literal_ready:
                    literal_ready.add(key)
            if row.building:
                state = "indexing"
            elif row.failed:
                state = "error"
            elif row.wanted == row.indexed and not dirty.intersection(spec.tables):
                state = "partial" if row.missing else "ready"
        result.append(
            IndexSource(
                source=key,
                area=spec.area,
                label=spec.label,
                status=state,
                indexed_at=row.indexed_at if row else None,
                missing=row.missing if row else 0,
            )
        )
    return result, searchable, prepared, literal_ready


def _filters(request, keys, params):
    clauses = ["d.source=ANY(:keys)"]
    params["keys"] = keys
    if request.history != "all":
        clauses.append("d.historical" if request.history == "archive" else "NOT d.historical")
    if request.since:
        params["since"] = request.since
        clauses.append("d.observed_at >= (CAST(:since AS timestamp) AT TIME ZONE 'UTC')")
    if request.until:
        params["until"] = request.until
        clauses.append(
            "d.observed_at < ((CAST(:until AS timestamp)+interval '1 day') AT TIME ZONE 'UTC')"
        )
    return " AND ".join(clauses)


def _match_terms(query, params):
    lowered = query.lower()
    params["q"] = lowered
    escaped = lowered.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    params["like"] = f"%{escaped}%" if len(query) >= 3 else f"{escaped}%"
    names = "d.names LIKE :like" if len(query) >= 3 else "left(d.names,96) LIKE :like"
    aliases = "d.aliases @> ARRAY[CAST(:q AS text)]"
    if "/" in query or ":" in query or re.fullmatch(r"[0-9.]+", query):
        try:
            network = ipaddress.ip_network(query, strict=False)
        except ValueError:
            pass
        else:
            params["network"] = str(network)
            names = "false"
    return [
        ("exact", aliases),
        ("name", names),
        ("text", "d.words @@ plainto_tsquery('simple',:q)"),
        ("related", "d.relation_words @@ plainto_tsquery('simple',:q)"),
    ]


def search_index(db: Session, request: IndexQuery, access):
    sources, allowed, frequent_ready, literal_ready = _scope(db, access, request.query.lower())
    result = IndexResult(items=[], sources=sources)
    info = {s.source: s for s in sources}
    if request.source and request.source not in info:
        # A stale/unknown filter and a source outside the caller's permissions look identical.
        raise HTTPException(404, "Источник недоступен")
    keys = (
        allowed
        if request.summary or not request.source
        else [k for k in allowed if k == request.source]
    )
    if not keys:
        if request.summary:
            result.total = 0
        return result
    params = {}
    where = _filters(request, keys, params)
    terms = _match_terms(request.query, params)
    table = "stools_search.document"
    ids = "SELECT d.source,d.key FROM " + table + " d WHERE " + where + " AND "
    exact = ids + "d.aliases @> ARRAY[CAST(:q AS text)]"
    if "network" in params:
        address = (
            "SELECT d.source,d.key FROM stools_search.address a "
            "JOIN stools_search.document d USING(source,key) WHERE "
            + where
            + " AND a.address && CAST(:network AS inet)"
        )
        exact = "(" + exact + " UNION " + address + ")"
    tiers = [exact] + [ids + predicate for _, predicate in terms[1:]]
    # Separate index scans keep an inet lookup or a frequent name from forcing a
    # sequential scan across unrelated modules. A key is counted once across tiers.
    literal_kind = literals.kind(params["q"])
    literal = None
    if literal_kind and all(k in literal_ready for k in keys):
        dated = request.history != "all" or request.since or request.until
        literal = literals.matches(literal_kind, dated, where)
    prepared = []
    if (
        request.history == "all"
        and not request.since
        and not request.until
        and "network" not in params
        and not literal
    ):
        prepared = [key for key in keys if key in frequent_ready]
    params["keys"] = [key for key in keys if key not in prepared]
    if request.summary:
        counts = frequent.counts(db, {**params, "keys": prepared}) if prepared else {}
        if literal:
            counts = dict(
                db.execute(
                    text(f"SELECT source,count(*) FROM ({literal}) hits GROUP BY source"),
                    {**params, "keys": keys},
                ).all()
            )
        elif params["keys"]:
            if "network" in params:
                matches = " UNION ".join(tiers)
            else:
                # A single BitmapOr also removes overlapping matches without sorting keys.
                predicates = " OR ".join("(" + item + ")" for _, item in terms)
                matches = ids + "(" + predicates + ")"
            counts.update(
                db.execute(
                    text(f"""SELECT source,count(*) FROM ({matches}) m
                GROUP BY source"""),
                    params,
                ).all()
            )
        for source in sources:
            source.count = counts.get(source.source, 0) if source.source in allowed else None
        result.total = counts.get(request.source, 0) if request.source else sum(counts.values())
        return result

    # Ask each index for at most enough keys to fill this page. In the first tier
    # no other rank can displace a result. Overlapping keys retain their best rank.
    if prepared and params["keys"]:
        # Combine valid precomputed groups with live lookups for just the
        # recently imported sources, preserving global rank and page boundaries.
        params.update(prepared=prepared, cap=request.offset + request.limit + 1)
        tiers = [
            f"""({branch}) UNION ALL SELECT p.source,unnest(p.keys[1:least(CAST(:cap AS bigint),2147483647)::int])
            FROM stools_search.posting p WHERE p.term=:q AND p.source=ANY(:prepared) AND p.rank={rank}"""
            for rank, branch in enumerate(tiers)
        ]
    params.update(lim=request.limit + 1, off=request.offset)
    if literal:
        params["keys"] = keys
        hits = f"SELECT source,key,priority FROM ({literal}) hits ORDER BY priority,source,key LIMIT :lim OFFSET :off"
    elif not params["keys"]:
        params.update(
            keys=prepared, offset=request.offset, endpos=request.offset + request.limit + 1
        )
        hits = frequent.PAGE_SQL
    elif request.offset >= 200:
        branches = " UNION ALL ".join(
            f"SELECT source,key,{rank} priority FROM ({branch}) h"
            for rank, branch in enumerate(tiers)
        )
        hits = f"""SELECT source,key,min(priority) AS priority FROM ({branches}) AS u
            GROUP BY source,key ORDER BY priority,source,key LIMIT :lim OFFSET :off"""
    else:
        target = request.offset + request.limit + 1
        ordered = {}
        for rank, branch in enumerate(tiers):
            if len(ordered) >= target:
                break
            params["cap"] = target
            rows = db.execute(
                text(
                    f"WITH hits AS MATERIALIZED ({branch}) SELECT source,key FROM hits ORDER BY source,key LIMIT :cap"
                ),
                params,
            )
            for source, key in rows:
                ordered.setdefault((source, key), rank)
                if len(ordered) >= target:
                    break
        page = list(ordered.items())[request.offset : target]
        if not page:
            return result
        params.update(
            sources=[item[0][0] for item in page],
            keys_on_page=[item[0][1] for item in page],
            ranks=[item[1] for item in page],
        )
        hits = """SELECT * FROM unnest(CAST(:sources AS text[]),CAST(:keys_on_page AS text[]),
            CAST(:ranks AS integer[])) h(source,key,priority)"""
    params["vm_code"] = literal_kind == "code" and bool(literal)
    rows = db.execute(
        text(f"""
        WITH page AS MATERIALIZED ({hits}), content AS MATERIALIZED (
            SELECT h.priority,d.source,d.key,d.title,d.href,d.entity_id,d.observed_at,d.historical,
                CASE WHEN h.priority=3 AND d.source='vm.host' AND :vm_code THEN upper(:q)
                     WHEN h.priority=3 THEN d.related ELSE d.body END AS evidence
            FROM page h JOIN {table} d USING(source,key)
        )
        SELECT c.priority,c.source,c.key,c.title,c.href,c.entity_id,c.observed_at,c.historical,
            x.first_char>1 AS shortened,substring(c.evidence FROM x.first_char FOR 201) AS excerpt
        FROM content c CROSS JOIN LATERAL(SELECT CASE WHEN c.priority<2 THEN 1 ELSE
            greatest(1,strpos(lower(c.evidence),:q)-48) END AS first_char) x
        ORDER BY c.priority,c.source,c.key
    """),
        params,
    ).all()
    result.has_more = len(rows) > request.limit
    for row in rows[: request.limit]:
        meta = info[row.source]
        safe_href = (
            row.href
            and row.href.startswith("/")
            and not row.href.startswith("//")
            and "\\" not in row.href
        )
        entity = (
            row.entity_id
            if row.entity_id
            and re.fullmatch(r"(?:(?:host|user|group):\d+|kscgroup:\d+:\d+)", row.entity_id)
            else None
        )
        result.items.append(
            Hit(
                source=row.source,
                area=meta.area,
                label=meta.label,
                key=row.key,
                title=row.title,
                reason=terms[row.priority][0],
                snippet=("…" if row.shortened else "")
                + " ".join(row.excerpt[:200].split())
                + ("…" if len(row.excerpt) > 200 else ""),
                href=row.href if safe_href else None,
                entity_id=entity,
                observed_at=row.observed_at,
                historical=row.historical,
            )
        )
    return result
