"""Resolve the destination after NAT using local inventory. Subnets never identify a host."""
from datetime import date
from functools import lru_cache
from ipaddress import ip_address
from typing import Any

from sqlalchemy import Select, column, select, table, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session

from api.modules.assets.services.os_lifecycle import eol_asset_ids
from api.modules.vm.services.query import level_of
from api.modules.vm.services.settings import load_settings
from api.platform.services.host_risk import host_risk_scores

# Restrict array expansion to rows containing a requested address. An IP can have
# several observations for the same asset, or several distinct assets behind a VIP.
_ASSETS = """
asset_hits(ip, asset_id, vip) AS (
    SELECT w.ip, a.id, false FROM wanted w JOIN asset a ON a.ip = w.ip
    UNION ALL
    SELECT w.ip, a.id, false FROM asset a
    CROSS JOIN LATERAL jsonb_array_elements_text(a.preserved_ips) v(ip)
    JOIN wanted w ON w.ip = v.ip WHERE a.preserved_ips ?| ARRAY(SELECT ip FROM wanted)
    UNION ALL
    SELECT w.ip, o.asset_id, false FROM wanted w JOIN asset_observation o ON o.ip = w.ip WHERE o.gone_at IS NULL
    UNION ALL
    SELECT w.ip, o.asset_id, false FROM asset_observation o
    CROSS JOIN LATERAL jsonb_array_elements_text(o.ips) v(ip)
    JOIN wanted w ON w.ip = v.ip WHERE o.gone_at IS NULL AND o.ips ?| ARRAY(SELECT ip FROM wanted)
    UNION ALL
    SELECT w.ip, m.asset_id, true FROM wanted w JOIN asset_host_endpoint e ON e.address = w.ip AND e.kind = 'vip'
    JOIN asset_host_link_member m ON m.group_id = e.group_id
    UNION ALL
    SELECT w.ip, e.target_host_id, false FROM wanted w JOIN asset_host_endpoint e ON e.target_ip = w.ip AND e.kind = 'nat'
),
named_assets AS (
    SELECT h.ip, a.id, coalesce(nullif(nullif(nullif(btrim(a.fqdn), ''), h.ip), a.ip),
                    nullif(nullif(nullif(btrim(a.name), ''), h.ip), a.ip)) AS name,
           a.name AS alias, bool_or(h.vip) AS vip
    FROM asset_hits h JOIN asset a ON a.id = h.asset_id AND a.merged_into IS NULL GROUP BY h.ip, a.id
),"""


def _postgres_sql(statement: Select[Any]) -> str:
    dialect = postgresql.dialect(paramstyle='named')  # type: ignore[no-untyped-call]
    return str(statement.compile(dialect=dialect, compile_kwargs={'literal_binds': True}))


@lru_cache(maxsize=64)
def _unnamed_eol_sql(as_of: date | None) -> str:
    assets = table('named_assets', column('id'), column('name'))
    eol = eol_asset_ids(as_of).subquery()
    unnamed = select(assets.c.id).where(assets.c.name.is_(None))
    return _postgres_sql(select(eol.c.asset_id).where(eol.c.asset_id.in_(unnamed)))


@lru_cache(maxsize=64)
def _sort_scores_sql(critical: int, include_vm: bool, as_of: date | None) -> str:
    assets = table('named_assets', column('id'))
    return _postgres_sql(host_risk_scores(select(assets.c.id), critical, include_vm=include_vm, as_of=as_of))


def host_ctes(address_query: str, assets_readable: bool, *, critical: int | None = None,
              include_vm: bool = False, with_alias: bool = False, include_unnamed: bool = False,
              as_of: date | None = None) -> str:
    # address_query is one of the two application-owned SELECTs. Only local
    # nginx bindings are joined for a reader without access to Assets.
    asset_ctes = _ASSETS if assets_readable else ''
    asset_rows = "SELECT ip,name,alias,id,'asset',vip FROM visible_assets UNION ALL" if assets_readable else ''
    fallback = 'AND NOT EXISTS (SELECT 1 FROM visible_assets a WHERE a.ip=w.ip)' if assets_readable else ''
    alias_field = " || jsonb_build_object('alias',h.alias)" if with_alias else ''
    scores = score_join = score_field = score_sort = ''
    if critical is not None and assets_readable:
        scores = f'host_scores AS ({_sort_scores_sql(critical, include_vm, as_of)}),'
        score_join = "LEFT JOIN host_scores v ON h.source='asset' AND v.asset_id=h.id"
        score_field = """ || CASE WHEN v.asset_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('host_score',v.score) END
                          || CASE WHEN v.eol THEN jsonb_build_object('os_eol',true) ELSE '{}'::jsonb END"""
        if include_vm:
            score_field += " || CASE WHEN v.has_vm THEN jsonb_build_object('vm_score',v.base_score) ELSE '{}'::jsonb END"
        score_sort = 'max(v.score) AS sort_risk,'
    visible_assets = ''
    if assets_readable:
        # A confirmed EoL asset can be identified only by its IP. Keep the existing
        # nginx fallback for other publications without a named inventory host.
        criteria = ''
        if not include_unnamed:
            eol_ids = 'SELECT asset_id FROM host_scores WHERE eol' if scores else _unnamed_eol_sql(as_of)
            criteria = f'WHERE name IS NOT NULL OR id IN ({eol_ids})'
        visible_assets = f'visible_assets AS (SELECT ip,coalesce(name,ip) AS name,alias,id,vip FROM named_assets {criteria}),'
    return f"""
    raw_addresses(raw) AS ({address_query}),
    parsed AS (
        SELECT raw, CASE WHEN pg_input_is_valid(btrim(raw), 'inet') THEN CAST(btrim(raw) AS inet) END AS addr FROM raw_addresses
    ),
    addresses AS (
        SELECT raw,host(addr) AS ip FROM parsed WHERE masklen(addr) = CASE family(addr) WHEN 4 THEN 32 ELSE 128 END
    ),
    wanted AS (SELECT DISTINCT ip FROM addresses),
    {asset_ctes}
    nginx_ips AS (
        SELECT s.latest_snapshot_id AS id, s.hostname, v.ip FROM radar_server s
        JOIN radar_address_binding b ON b.server_id=s.id CROSS JOIN LATERAL jsonb_array_elements_text(b.addresses) v(ip)
        WHERE s.latest_snapshot_id IS NOT NULL
        UNION
        SELECT s.latest_snapshot_id, s.hostname, split_part(socket.endpoint, ':', 1)
        FROM radar_server s JOIN radar_snapshot sn ON sn.id=s.latest_snapshot_id
        CROSS JOIN LATERAL jsonb_array_elements_text(jsonb_path_query_array(sn.document, '$.servers[*].listen[*]') ||
                              jsonb_path_query_array(sn.document, '$.streams[*].listen[*]')) v(listener)
        CROSS JOIN LATERAL (SELECT split_part(trim(v.listener), ' ', 1) AS endpoint) socket
        WHERE socket.endpoint ~ '^[0-9]+([.][0-9]+){{3}}(:[0-9]{{1,5}})?$'
          AND CASE WHEN socket.endpoint ~ ':[0-9]{{1,5}}$' THEN CAST(split_part(socket.endpoint, ':', 2) AS int) BETWEEN 1 AND 65535
                   ELSE true END
    ),
    {scores} {visible_assets}
    host_rows(ip,name,alias,id,source,vip) AS (
        {asset_rows}
        SELECT w.ip,s.hostname,s.hostname,s.id,'nginx',false FROM wanted w
        JOIN nginx_ips s ON s.ip=w.ip WHERE family(CAST(w.ip AS inet))=4
          AND NOT (CAST(w.ip AS inet) <<= inet '0.0.0.0/8' OR CAST(w.ip AS inet) <<= inet '127.0.0.0/8'
                OR CAST(w.ip AS inet) <<= inet '224.0.0.0/3') {fallback}
    ),
    publication_hosts AS (
        SELECT a.raw, min(lower(h.name)) AS sort_name, {score_sort}
               jsonb_agg(jsonb_build_object('name',h.name,'id',h.id,'source',h.source,'vip',h.vip){score_field}{alias_field}
                         ORDER BY lower(h.name),h.id) AS servers,
               array_agg(h.name) || array_agg(h.alias) AS names
        FROM addresses a JOIN host_rows h ON a.ip=h.ip {score_join} GROUP BY a.raw
    ) """


def hosts_by_ip(db: Session, addresses: set[str], assets_readable: bool, *, include_unnamed: bool = False) -> dict:
    if not addresses:
        return {}
    ctes = host_ctes('SELECT unnest(CAST(:ips AS text[]))', assets_readable, include_unnamed=include_unnamed,
                     as_of=db.info.get('radar_as_of'))
    return dict(db.execute(text('WITH ' + ctes + 'SELECT raw,servers FROM publication_hosts'),
                           {'ips': sorted(addresses)}).all())


def enrich_page(db: Session, page: list[dict], assets_readable: bool) -> None:
    addresses = {row['publication'].get('internal') for row in page if isinstance(row['publication'].get('internal'), str)}
    matches = hosts_by_ip(db, addresses, assets_readable)
    for row in page:
        row['servers'] = matches.get(str(row['publication'].get('internal')), [])


def destination_hosts(db: Session, endpoints: set[tuple[str, str]], catalog: list[dict], assets_readable: bool) -> dict:
    """Resolve each (address, local owner) once across the visible page."""
    by_name = {}
    ips, names = set(), set()
    for address, owner in endpoints:
        if owner:
            names.add(owner)
            continue
        try:
            ip_address(address)
            ips.add(address)
        except ValueError:
            names.add(address)
    # Even a candidate without a hostname can make an IP ambiguous.
    by_ip = hosts_by_ip(db, ips, assets_readable, include_unnamed=True)
    nginx = {s['hostname'].lower().rstrip('.'): {'source': 'nginx', 'id': s['snapshot_id'],
             'name': s['hostname'], 'vip': False} for s in catalog}
    if names and assets_readable:
        # A short name can belong to multiple hosts. Only an exact, unique name carries VM risk.
        stmt = text("""SELECT a.id, a.name, a.fqdn, a.ip FROM asset a WHERE a.merged_into IS NULL
                       AND (lower(rtrim(a.name,'.')) = ANY(:names) OR lower(rtrim(a.fqdn,'.')) = ANY(:names))""")
        for asset_id, name, fqdn, primary_ip in db.execute(stmt, {'names': sorted(names)}):
            host = {'source': 'asset', 'id': asset_id, 'name': fqdn if fqdn and fqdn != primary_ip else name, 'vip': False}
            for alias in {v.lower().rstrip('.') for v in (name, fqdn) if v} & names:
                by_name[alias] = None if alias in by_name else host
    matches = {}
    for address, owner in endpoints:
        name = owner or address
        if not owner and address in ips:
            hosts = by_ip.get(address, [])
            matches[address, owner] = (hosts, len(hosts) > 1)
        else:
            host = by_name.get(name) or nginx.get(name)
            matches[address, owner] = ([host] if host else [], name in by_name and by_name[name] is None)
    return matches


def exact_destination_assets(db: Session, endpoints: set[tuple[str, str]]) -> dict:
    """Count all exact asset candidates, including unnamed ones, before attaching VM risk."""
    ips, names = set(), set()
    for address, owner in endpoints:
        value = owner or address
        try:
            ips.add(str(ip_address(value)))
        except ValueError:
            names.add(value.lower().rstrip('.'))
    if not (ips or names):
        return {}
    sql = """WITH wanted(ip) AS (SELECT unnest(CAST(:ips AS text[]))), """ + _ASSETS + """
        candidates AS (
            SELECT ip AS key,id,coalesce(name,ip) AS label FROM named_assets
            UNION
            SELECT n.key,a.id,coalesce(nullif(a.fqdn,''),nullif(a.name,''),a.ip) AS label
            FROM unnest(CAST(:names AS text[])) n(key) JOIN asset a ON
              (lower(rtrim(a.name,'.'))=n.key OR lower(rtrim(a.fqdn,'.'))=n.key)
            WHERE a.merged_into IS NULL
        )
        SELECT key,count(DISTINCT id),min(id),min(label) FROM candidates GROUP BY key"""
    return {key: (count > 1, {'source': 'asset', 'id': asset_id, 'name': label} if count == 1 else None)
            for key, count, asset_id, label in db.execute(text(sql), {'ips': sorted(ips), 'names': sorted(names)})}


def group_destination_hosts(endpoints, matches):
    grouped = {}
    for address, owner in endpoints:
        hosts, ambiguous = matches[address, owner]
        # A shared terminal address does not establish which asset received this route.
        for host in hosts or [None]:
            key = (host['source'], host['id'], ambiguous) if host else ('address', address)
            item = grouped.setdefault(key, {'server': dict(host) if host else None, 'addresses': set(), 'ambiguous': False})
            item['addresses'].add(address)
            item['ambiguous'] |= ambiguous
    for item in grouped.values():
        item['addresses'] = sorted(item['addresses'])
    return list(grouped.values())


def enrich_host_risk(db: Session, servers: list[dict[str, Any]], *, include_vm: bool,
                     prescored: bool = False, counts: bool = False) -> None:
    """Enrich exact asset matches together. Prescored rows use the same host risk SELECT."""
    if not servers:
        return
    levels = load_settings(db).weights.levels
    with_counts = counts and include_vm
    if with_counts or not prescored:
        query = host_risk_scores({h['id'] for h in servers}, levels.critical, include_vm=include_vm,
                                 counts=levels if with_counts else None, as_of=db.info.get('radar_as_of'))
        scores = {row.asset_id: row for row in db.execute(query)}
        for host in servers:
            row = scores.get(host['id'])
            if row is not None:
                host['host_score'] = row.score
                if row.eol:
                    host['os_eol'] = True
                if include_vm and row.has_vm:
                    host['vm_score'] = row.base_score
                    if with_counts:
                        host.update(vm_high=row.high, vm_critical=row.critical)
    for host in servers:
        if host.get('host_score') is not None:
            host['host_level'] = level_of(host['host_score'], levels)
        if host.get('vm_score') is not None:
            host['vm_level'] = level_of(host['vm_score'], levels)
