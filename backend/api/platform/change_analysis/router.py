import datetime as dt
import json
import time
from collections import defaultdict
from contextlib import closing
from typing import Annotated, Literal
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from api.db.base import get_db
from api.modules.assets.core.external_dns import fqdn
from api.modules.assets.models import Asset
from api.platform.radar_bundle.runtime import active_package
from api.platform.services.access import allows
from api.rbac import current_access
from api.settings import Settings, get_settings

from . import index
from .hosts import asset_matches, for_host

router = APIRouter()
AREAS = {"ad": "ad", "ksc": "ksc", "nginx": "radar", "nettrace": "radar", "external_domains": "radar"}
SOURCE = Literal["ad", "ksc", "nginx", "nettrace", "external_domains"]


def evidence(ref, object_key):
    if ref.source == "ksc":
        href = f"/ksc/servers/{ref.scope}/changes?snapshot={ref.id}"
    elif ref.source == "ad":
        href = f"/ad/domains/{ref.scope}/findings?snapshot={ref.id}"
    elif ref.source == "nginx":
        href = f"/radar/nginx/{ref.id}"
    elif ref.source == "external_domains" and str(ref.scope).startswith("inventory:"):
        href = "/radar/applications?" + urlencode({"domain": object_key, "sample": ref.id})
    elif ref.source == "external_domains":
        href = "/radar/domains?" + urlencode({"domain": object_key, "tab": "history", "report": ref.id})
    else:
        device_id = quote(object_key.split(':', 2)[2], safe='')
        href = f"/radar/nettrace/snapshots/{ref.id}/devices/{device_id}"
    return {"id": ref.id, "at": ref.at, "href": href}


@router.get("/api/change-analysis")
def history(
    db: Annotated[Session, Depends(get_db)],
    access: Annotated[dict, Depends(current_access)],
    settings: Annotated[Settings, Depends(get_settings)],
    since: dt.datetime,
    until: dt.datetime,
    source: SOURCE | None = None,
    domain: Annotated[str | None, Query(min_length=1, max_length=254)] = None,
    host_id: Annotated[int | None, Query(gt=0)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
):
    if (
        since.tzinfo is None
        or until.tzinfo is None
        or not dt.timedelta(0) < until - since <= dt.timedelta(days=366)
    ):
        raise HTTPException(422, "Выберите период до 366 дней с часовым поясом")
    if domain is not None:
        domain = fqdn(domain.strip())
        if not domain or source not in (None, "external_domains") or host_id:
            raise HTTPException(422, "Выберите полное доменное имя для источника External domains")
        source = "external_domains"
    available = [s for s, area in AREAS.items() if allows(access, area, "read")]
    if "external_domains" in available:
        # A domain can resolve to multiple hosts. The shared cache holds live reports only.
        if host_id:
            available.remove("external_domains")
        elif active_package(db) is not None:
            if source == "external_domains":
                raise HTTPException(409, "История External domains недоступна в диагностическом срезе Радара")
            available.remove("external_domains")
    if (
        not available
        or (source and source not in available)
        or (host_id and not allows(access, "assets", "read"))
    ):
        raise HTTPException(403, "Нет доступа к выбранному источнику")
    sources = [source] if source else available
    aliases = for_host(db, host_id, sources) if host_id is not None else None
    scopes = index.manifest(db, settings.data_dir, sources, domain=domain)
    start, end = (v.astimezone(dt.UTC).isoformat() for v in (since, until))
    baseline = defaultdict(int)
    pairs = {}
    all_keys = set()
    first = {}
    ambiguous = set()
    for (src, _), refs in scopes.items():
        if refs:
            first[src] = min(first.get(src, refs[0].at), refs[0].at)
        if refs and refs[0].at < end:
            baseline[src] += int(len([r for r in refs if r.at < end]) == 1)
        times = defaultdict(set)
        for ref in refs:
            if start <= ref.at < end:
                times[ref.at].add(ref.token.split(":")[0])
        if any(len(values) > 1 for values in times.values()):
            ambiguous.add(src)
        for pair in index.adjacent(refs):
            key = pair.key
            all_keys.add(key)
            if start <= pair.current.at < end:
                pairs[key] = pair
    pending = defaultdict(list)
    coverage = {
        s: {
            "source": s,
            "scopes": sum(src == s for src, _ in scopes),
            "baseline_only": baseline[s],
            "comparisons": 0,
            "pending": 0,
            "partial": 0,
            "errors": 0,
            "first": first.get(s),
            "notes": (["Разные снимки с одинаковым временем сбора"] if s in ambiguous else []),
        }
        for s in sources
    }
    with closing(index.connect(settings.data_dir)) as cache:
        cache.execute("CREATE TEMP TABLE wanted (key TEXT PRIMARY KEY)")
        cache.executemany("INSERT INTO wanted VALUES (?)", ((key,) for key in pairs))
        binds = ",".join("?" for _ in sources)
        obsolete = set() if domain else {
            r["source"]
            for r in cache.execute(
                f"SELECT source,key FROM pair WHERE source IN ({binds})", sources
            )
            if r["key"] not in all_keys
        }
        rows = {r["key"]: r for r in cache.execute("SELECT p.* FROM wanted JOIN pair p USING(key)")}
        for key, pair in pairs.items():
            s = pair.current.source
            meta = coverage[s]
            meta["comparisons"] += 1
            row = rows.get(key)
            if not row or (row["status"] == "error" and row["retry_at"] <= time.time()):
                meta["pending"] += 1
                pending[s].append(pair)
            elif row["status"] in ("partial", "gap", "error"):
                meta["partial" if row["status"] == "partial" else "errors"] += 1
                if row["detail"] not in meta["notes"]:
                    meta["notes"].append(row["detail"])
        condition = ""
        if aliases is not None:
            cache.execute("CREATE TEMP TABLE mine (alias TEXT PRIMARY KEY)")
            cache.executemany("INSERT INTO mine VALUES (?)", ((a,) for a in aliases))
            condition = "WHERE EXISTS(SELECT 1 FROM alias a JOIN mine m ON m.alias=a.alias WHERE a.event_id=e.id)"
        hits = cache.execute(
            f"SELECT e.* FROM event e JOIN wanted w ON w.key=e.pair {condition} ORDER BY e.at DESC,e.id DESC LIMIT ? OFFSET ?",
            (limit + 1, offset),
        ).fetchall()
        items = []
        alias_rows = defaultdict(list)
        if hits and allows(access, "assets", "read"):
            ids = [r["id"] for r in hits[:limit]]
            binds = ",".join("?" for _ in ids)
            for row in cache.execute(
                f"SELECT event_id,alias FROM alias WHERE event_id IN ({binds})", ids
            ):
                alias_rows[row["event_id"]].append(row["alias"])
        matches = asset_matches(db, {a for values in alias_rows.values() for a in values})
        host_names = {}
        if matches:
            host_names = {
                a.id: a.fqdn or a.name or f"Хост #{a.id}"
                for a in db.scalars(select(Asset).where(Asset.id.in_(set(matches.values()))))
            }
        for row in hits[:limit]:
            pair = pairs[row["pair"]]
            linked = {}
            for a in sorted(alias_rows[row["id"]], key=lambda key: key.startswith("ip:")):
                if a in matches:
                    aid = matches[a]
                    linked.setdefault(
                        aid, {"id": aid, "name": host_names[aid], "by_ip": a.startswith("ip:")}
                    )
            items.append(
                {
                    "id": row["id"],
                    "source": pair.current.source,
                    "label": row["label"],
                    "field": row["field"],
                    "before": json.loads(row["before_json"]) if row["before_json"] else None,
                    "after": json.loads(row["after_json"]) if row["after_json"] else None,
                    "previous": evidence(pair.previous, row["object_key"]),
                    "current": evidence(pair.current, row["object_key"]),
                    "hosts": list(linked.values()),
                }
            )
    for s in pending.keys() | obsolete:
        index.schedule(settings.data_dir, s, pending[s], clean=s in obsolete)
    return {
        "items": items,
        "has_more": len(hits) > limit,
        "coverage": list(coverage.values()),
        "available": available,
    }
