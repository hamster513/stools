"""Group filtered publications before paging; retain the source for every visible mapping."""
from ipaddress import ip_interface

from sqlalchemy import text

from api.modules.radar.paths import port_ranges, transport_name


def grouped_page(db, prefix, clause, params, order, server_groups, select_servers, clustered):
    internal = "NULLIF(lower(trim(p.value->>'internal')), '')"
    # A host and its /32 or /128 representation identify the same destination.
    address_key = f"""coalesce(CASE WHEN pg_input_is_valid({internal}, 'inet') THEN
           CASE WHEN masklen(({internal})::inet) = CASE family(({internal})::inet) WHEN 4 THEN 32 ELSE 128 END
                THEN host(({internal})::inet) ELSE text(({internal})::inet) END ELSE {internal} END,
           'unknown:' || coalesce(p.value->>'external',''))"""
    key = "'ip:' || " + address_key
    if server_groups:
        key = f"coalesce('name:' || nullif(lower(rtrim(trim(member.value->>'name'),'.')),''), {key})"
    physical = 'd.source_name' if clustered else 'd.name'
    ctes = (prefix.rstrip() + ', ' if prefix else 'WITH ') + f"""
        matched AS (
            SELECT {key} AS group_key, d.id AS device_row_id, d.name AS device_name, {physical} AS source_name,
                   p.idx-1 AS publication_index, p.value AS publication {select_servers},
                   row_number() OVER (ORDER BY {order}, {key}) AS position {clause}
        ), grouped AS (
            SELECT group_key, min(position) AS first_position FROM matched GROUP BY group_key
        )"""
    sql = ctes + """, page AS (
        SELECT group_key, first_position, count(*) OVER () AS total FROM grouped
        ORDER BY first_position,group_key LIMIT :limit OFFSET :offset
    ) SELECT m.*,page.total FROM page JOIN matched m USING(group_key) ORDER BY page.first_position,m.position"""
    rows = [dict(r) for r in db.execute(text(sql), params).mappings()]
    total = rows[0]['total'] if rows else 0
    if not rows and params['offset']:
        total = db.scalar(text(ctes + ' SELECT count(*) FROM grouped'), params)
    return rows, total


def _address(value):
    try:
        addr = ip_interface(value)
        return str(addr.ip) if addr.network.prefixlen == addr.max_prefixlen else str(addr)
    except (ValueError, TypeError):
        return str(value or '').strip()


def _ports(value):
    raw = str(value or '').lower().strip()
    ranges = port_ranges(raw)
    if not ranges:
        return raw
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    if merged == [(1, 65535)]:
        return 'any'
    return ','.join(str(lo) if lo == hi else f'{lo}-{hi}' for lo, hi in merged)


def _summarize(key, rows):
    mappings, servers, destinations, reason_indices = {}, {}, {}, {}
    for row in rows:
        pub = row['publication']
        route = (_address(pub.get('external')), _address(pub.get('internal')),
                 transport_name(pub.get('protocol')), _ports(pub.get('ports')))
        if route not in mappings:
            mappings[route] = {'publication': dict(zip(('external', 'internal', 'protocol', 'ports'), route)), 'sources': {}}
        sources = mappings[route]['sources']
        ref = row['device_row_id'], row['publication_index']
        sources[ref] = {k: row[k] for k in ('device_row_id', 'publication_index', 'source_name', 'device_name')}
        sources[ref]['firewall_access'] = row['firewall_access']
        if row['nginx_destination_reasons']:
            sources[ref]['reason_indices'] = [reason_indices.setdefault(reason, len(reason_indices))
                                              for reason in row['nginx_destination_reasons']]
        for host in row['servers']:
            servers.setdefault((host['source'], host['id']), host)
        for dest in row['nginx_destination_hosts']:
            host = dest['server']
            identity = (host['source'], host['id'], dest['ambiguous']) if host else ('address', tuple(dest['addresses']))
            entry = destinations.setdefault(identity, {'server': host, 'addresses': set(), 'ambiguous': False})
            entry['addresses'].update(dest['addresses'])
            entry['ambiguous'] |= dest['ambiguous']
    for mapping in mappings.values():
        mapping['sources'] = list(mapping['sources'].values())
    for dest in destinations.values():
        dest['addresses'] = sorted(dest['addresses'])
    return {'key': key, 'mappings': list(mappings.values()), 'servers': list(servers.values()),
            'nginx_destination_hosts': list(destinations.values()), 'nginx_incomplete': bool(reason_indices),
            'nginx_destination_reasons': list(reason_indices)}


def summarize_groups(rows):
    buckets = {}
    for row in rows:
        buckets.setdefault(row['group_key'], []).append(row)
    return [_summarize(key, members) for key, members in buckets.items()]
