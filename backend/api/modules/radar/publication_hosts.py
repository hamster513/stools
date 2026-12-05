"""Resolve the destination after NAT using local inventory. Subnets never identify a host."""
from functools import cache
from ipaddress import ip_address

from sqlalchemy import column, select, table, text
from sqlalchemy.orm import Session

from api.modules.vm.services.query import asset_open_risk_scores, level_of
from api.modules.vm.services.settings import load_settings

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


@cache
def _sort_scores_sql() -> str:
    # Only sorting needs the entire publication set. Both the query and its constants are static.
    assets = table('named_assets', column('id'), column('name'))
    ids = select(assets.c.id).where(assets.c.name.is_not(None))
    return str(asset_open_risk_scores(ids).compile(compile_kwargs={'literal_binds': True}))


def host_ctes(address_query: str, assets_readable: bool, sort_by_risk: bool = False, with_alias: bool = False) -> str:
    # address_query is one of the two application-owned SELECTs. Only local
    # nginx bindings are joined for a reader without access to Assets.
    asset_ctes = _ASSETS if assets_readable else ''
    asset_rows = """SELECT ip,name,alias,id,'asset' AS source,vip FROM named_assets WHERE name IS NOT NULL
                    UNION ALL""" if assets_readable else ''
    fallback = 'AND NOT EXISTS (SELECT 1 FROM named_assets a WHERE a.ip=w.ip AND a.name IS NOT NULL)' if assets_readable else ''
    alias_field = " || jsonb_build_object('alias',h.alias)" if with_alias else ''
    scores = score_join = score_field = score_sort = ''
    if sort_by_risk:
        scores = f'vm_scores AS ({_sort_scores_sql()}),'
        score_join = "LEFT JOIN vm_scores v ON h.source='asset' AND v.asset_id=h.id"
        score_field = " || CASE WHEN v.asset_id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('vm_score',v.score) END"
        score_sort = 'max(v.score) AS sort_risk,'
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
    host_rows(ip,name,alias,id,source,vip) AS (
        {asset_rows}
        SELECT w.ip,s.hostname,s.hostname,s.id,'nginx',false FROM wanted w
        JOIN nginx_ips s ON s.ip=w.ip WHERE family(CAST(w.ip AS inet))=4
          AND NOT (CAST(w.ip AS inet) <<= inet '0.0.0.0/8' OR CAST(w.ip AS inet) <<= inet '127.0.0.0/8'
                OR CAST(w.ip AS inet) <<= inet '224.0.0.0/3') {fallback}
    ),
    {scores}
    publication_hosts AS (
        SELECT a.raw, min(lower(h.name)) AS sort_name, {score_sort}
               jsonb_agg(jsonb_build_object('name',h.name,'id',h.id,'source',h.source,'vip',h.vip){score_field}{alias_field}
                         ORDER BY lower(h.name),h.id) AS servers,
               array_agg(h.name) || array_agg(h.alias) AS names
        FROM addresses a JOIN host_rows h ON a.ip=h.ip {score_join} GROUP BY a.raw
    ) """


def hosts_by_ip(db: Session, addresses: set[str], assets_readable: bool) -> dict:
    if not addresses:
        return {}
    ctes = host_ctes('SELECT unnest(CAST(:ips AS text[]))', assets_readable)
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
    by_ip = hosts_by_ip(db, ips, assets_readable)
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
        for host in hosts or [None]:
            key = (host['source'], host['id']) if host else ('address', address)
            item = grouped.setdefault(key, {'server': host, 'addresses': set(), 'ambiguous': False})
            item['addresses'].add(address)
            item['ambiguous'] |= ambiguous
    for item in grouped.values():
        item['addresses'] = sorted(item['addresses'])
    return list(grouped.values())


def enrich_vm_risk(db: Session, page: list[dict], *, prescored: bool, counts: bool = False) -> None:
    servers = [host for row in page for host in row['servers'] if host['source'] == 'asset']
    servers.extend(host for row in page for dest in row.get('nginx_destination_hosts', [])
                   if (host := dest['server']) and host['source'] == 'asset')
    if not servers:
        return
    levels = load_settings(db).weights.levels if counts else None
    if counts:
        scores = {row.asset_id: row for row in db.execute(asset_open_risk_scores({h['id'] for h in servers}, levels))}
        for host in servers:
            row = scores.get(host['id'])
            if row is not None:
                host.update(vm_score=row.score, vm_high=row.high, vm_critical=row.critical)
    elif not prescored:
        # Name searches and other sorts only need scores for the assets visible on this page.
        scores = dict(db.execute(asset_open_risk_scores({host['id'] for host in servers})).all())
        for host in servers:
            if host['id'] in scores:
                host['vm_score'] = scores[host['id']]
    scored = [host for host in servers if host.get('vm_score') is not None]
    if scored:
        levels = levels or load_settings(db).weights.levels
        for host in scored:
            host['vm_level'] = level_of(host['vm_score'], levels)
