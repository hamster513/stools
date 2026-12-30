"""Lazy configuration paths; never opens a network connection."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import Field, field_validator
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from api.modules.radar import clusters, scanfactory
from api.modules.radar.catalog import catalog_asset, nginx_catalog
from api.modules.radar.destinations import DestinationIndex, DestinationReason
from api.modules.radar.firewall_store import fill_legacy_ingress
from api.modules.radar.models import (
    NettraceConfig,
    NettraceDevice,
    RadarAddressBinding,
    RadarServer,
    RadarSnapshot,
)
from api.modules.radar.nettrace_client import StrictModel
from api.modules.radar.nettrace_service import connection_ready, saved_snapshot
from api.modules.radar.observed_ports import attach_observations
from api.modules.radar.paths import (
    ipv4,
    nat_candidates,
    parse_listener,
    service_query,
    target_candidates,
)
from api.modules.radar.publication_checks import latest_checks
from api.modules.radar.publication_groups import grouped_page, summarize_groups
from api.modules.radar.publication_hosts import (
    destination_hosts,
    enrich_host_risk,
    enrich_page,
    group_destination_hosts,
    host_ctes,
)
from api.modules.radar.snapshot_document import snapshot_document
from api.modules.vm.services.query import level_bounds
from api.modules.vm.services.settings import load_settings as load_vm_settings
from api.platform.radar_bundle.runtime import radar_db
from api.platform.services.access import Access, allows
from api.rbac import current_access

router = APIRouter(tags=['radar'])
DB = Annotated[Session, Depends(radar_db)]
Rights = Annotated[Access, Depends(current_access)]
MAX_CANDIDATES = 200


class AddressesIn(StrictModel):
    addresses: list[str] = Field(default_factory=list, max_length=64)

    @field_validator('addresses')
    @classmethod
    def valid_addresses(cls, values: list[str]) -> list[str]:
        normalized = []
        for value in values:
            ip = ipaddress.IPv4Address(value.strip())
            if int(ip) < 2**24 or ip.is_unspecified or ip.is_multicast or ip.is_loopback or int(ip) >= int(ipaddress.IPv4Address('240.0.0.0')):
                raise ValueError('Нужен адрес интерфейса сервера, не wildcard/loopback/multicast')
            normalized.append(str(ip))
        return sorted(set(normalized))


@router.get('/nginx/servers/{server_id}/addresses')
def addresses(server_id: int, db: DB) -> dict[str, Any]:
    if db.get(RadarServer, server_id) is None:
        raise HTTPException(404, 'Сервер nginx не найден')
    row = db.get(RadarAddressBinding, server_id)
    return {'addresses': row.addresses if row else [], 'updated_at': row.updated_at if row else None}


@router.put('/nginx/servers/{server_id}/addresses')
def save_addresses(server_id: int, payload: AddressesIn, request: Request, db: DB) -> dict[str, Any]:
    if db.get(RadarServer, server_id) is None:
        raise HTTPException(404, 'Сервер nginx не найден')
    now = dt.datetime.now(dt.UTC)
    db.execute(insert(RadarAddressBinding).values(server_id=server_id, addresses=payload.addresses, updated_at=now)
               .on_conflict_do_update(index_elements=['server_id'], set_={'addresses': payload.addresses, 'updated_at': now}))
    db.commit()
    request.state.audit_summary = 'Ручные адреса сервера nginx обновлены для корреляции путей'
    return {'addresses': payload.addresses, 'updated_at': now}


PublicationSort = Literal['external', 'internal', 'server', 'severity', 'protocol', 'ports', 'firewall']


def _search_pattern(value: str) -> str:
    return '%' + value.strip().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'


def _publication_order(field: PublicationSort | None, direction: Literal['asc', 'desc'], server_groups: bool = False) -> str:
    # Only application-owned expressions reach ORDER BY. The original row index is also its link identifier.
    keys = []
    if field in ('external', 'internal'):
        address = "btrim(p.value->>'external')" if field == 'external' else "btrim(p.value->>'internal')"
        keys = [f"CASE WHEN pg_input_is_valid({address}, 'inet') THEN CAST({address} AS inet) END", f"lower({address})"]
    elif field == 'ports':
        ports = "btrim(p.value->>'ports')"
        keys = [rf"""CASE WHEN {ports} ~ '^[0-9]{{1,5}}(\s*[,-]\s*[0-9]{{1,5}})*$'
                 THEN CAST(regexp_split_to_array({ports}, '\s*[,-]\s*') AS integer[]) END""", f"lower({ports})"]
    elif field == 'protocol':
        keys = ["lower(p.value->>'protocol')"]
    elif field == 'server':
        keys = ["lower(member.value->>'name')" if server_groups else 'h.sort_name']
    elif field == 'severity':
        keys = ["(member.value->>'host_score')::integer" if server_groups else 'h.sort_risk']
    elif field == 'firewall':
        keys = ['lower(d.name)']
    suffix = ' DESC NULLS LAST' if direction == 'desc' else ' ASC NULLS LAST'
    return ', '.join([*(key + suffix for key in keys), 'd.id', 'p.idx'])


def _overview_destinations(db: Session, access: Access, page: list[dict]) -> None:
    try:
        catalog, _, _ = nginx_catalog(db, access)
    except HTTPException as exc:
        if exc.status_code != 413:
            raise
        for row in page:
            row.update(nginx_destinations=[], nginx_destination_hosts=[], nginx_incomplete=True,
                       nginx_destination_reasons=[DestinationReason('catalog_limit')])
        return
    index = DestinationIndex(catalog)
    rules = {}
    if catalog:
        stmt = text("""SELECT d.id, r->>'id', r->>'service' FROM radar_nettrace_device d
                       CROSS JOIN LATERAL jsonb_array_elements(d.document->'rules') r
                       WHERE d.id = ANY(:devices) AND r->>'id' = ANY(:rule_ids)""")
        devices = sorted({row['device_row_id'] for row in page})
        rule_ids = sorted({value for row in page if (value := row['publication'].get('nat_rule_id'))})
        for device, rule_id, service in db.execute(stmt, {'devices': devices, 'rule_ids': rule_ids}):
            key = device, rule_id
            rules[key] = None if key in rules else {'service': service}
    terminals = []
    for row in page:
        pub = row['publication']
        rule = rules.get((row['device_row_id'], pub.get('nat_rule_id')))
        ends, reasons = index.resolve(pub, rule)
        row['nginx_destination_reasons'] = reasons
        row['nginx_incomplete'] = bool(reasons)
        terminals.append(ends)
        row['nginx_destinations'] = sorted({address for address, _ in ends})
    matches = destination_hosts(db, {end for ends in terminals for end in ends}, catalog, allows(access, 'assets', 'read'))
    for row, ends in zip(page, terminals):
        row['nginx_destination_hosts'] = group_destination_hosts(ends, matches)


def _enrich_path_assets(db: Session, access: Access, items: list[dict[str, Any]]) -> None:
    if allows(access, 'assets', 'read'):
        enrich_host_risk(db, [asset for item in items if (asset := item.get('asset'))],
                         include_vm=allows(access, 'vm', 'read'))


@router.get('/paths/publications')
def publications(db: DB, q: str = Query('', max_length=255), with_checks: bool = False,
                 offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100),
                 sort: PublicationSort | None = None, direction: Literal['asc', 'desc'] = 'asc',
                 access: Annotated[Access | None, Depends(current_access)] = None, overview: bool = False,
                 group_by: Literal['internal', 'server'] | None = None,
                 external_ip: Annotated[str, Query(max_length=255)] = '', internal_ip: Annotated[str, Query(max_length=255)] = '',
                 firewall: Annotated[str, Query(max_length=255)] = '',
                 protocol_filter: Literal['tcp', 'udp', 'icmp', 'any'] | None = None,
                 port_filter: Annotated[int | None, Query(ge=1, le=65535)] = None,
                 severity_filter: Literal['critical', 'high', 'medium', 'low', 'clean', 'unknown'] | None = None,
                 firewall_access: Literal['all', 'subset', 'blocked', 'unknown'] | None = None) -> dict[str, Any]:
    if firewall_access and not overview:
        raise HTTPException(422, 'Отбор по доступу firewall доступен в Обзоре.')
    if group_by and (not overview or with_checks):
        raise HTTPException(422, 'Группировка доступна в обзоре публикаций.')
    if severity_filter and not group_by:
        raise HTTPException(422, 'Отбор по критичности доступен в сгруппированном обзоре.')
    server_groups = group_by == 'server'
    expand_servers = server_groups or severity_filter is not None
    assets_readable = allows(access or {}, 'assets', 'read')
    vm_readable = assets_readable and allows(access or {}, 'vm', 'read')
    if severity_filter and not assets_readable:
        raise HTTPException(403, 'Для отбора по риску хоста нужен доступ к Assets.')
    if severity_filter and severity_filter != 'critical' and not vm_readable:
        raise HTTPException(403, 'Для этого уровня риска нужен доступ к VM.')
    cfg = db.get(NettraceConfig, 1)
    snap = saved_snapshot(db, cfg)
    if snap is None:
        return {'configured': connection_ready(cfg), 'snapshot': None, 'items': [], 'total': 0, 'incomplete_devices': 0}
    source = """FROM radar_nettrace_device d CROSS JOIN LATERAL jsonb_array_elements(d.document->'publications') WITH ORDINALITY AS p(value,idx)"""
    restriction = " WHERE d.snapshot_id=:sid AND d.document->'publications_meta'->>'status'='ok'"
    params: dict[str, Any] = {'sid': snap.id, 'limit': limit, 'offset': offset}
    prefix = ''
    include_policy = overview or with_checks
    members = clusters.membership(clusters.directory(db, cfg)['groups'])
    if members:
        params['members'] = json.dumps(members)
        # A cluster can publish the same tuple with different member policies.
        distinguish_access = include_policy and not group_by
        access_partition = ("coalesce(member_access.status, 'unknown'), member_access.data->>'ingress_status', "
                            "member_access.data->'interfaces',") if distinguish_access else ''
        member_join = ('LEFT JOIN radar_publication_access member_access ON member_access.device_row_id=r.id '
                       'AND member_access.publication_index=p.idx-1') if distinguish_access else ''
        prefix = f'''WITH roster AS (
          SELECT d.id,d.device_id,d.name,CAST(:members AS jsonb)->>d.device_id AS cluster
          FROM radar_nettrace_device d WHERE d.snapshot_id=:sid
        ), entries AS (
          SELECT r.id,r.device_id,coalesce(r.cluster,r.name) AS name,r.name AS source_name,r.cluster,p.value,p.idx,
            row_number() OVER (PARTITION BY r.cluster, {access_partition}
              CASE WHEN r.cluster IS NULL THEN r.id END, CASE WHEN r.cluster IS NULL THEN p.idx END,
              (p.value - 'nat_rule_id') ORDER BY r.id,p.idx) AS copy_number
          FROM roster r JOIN radar_nettrace_device raw ON raw.id=r.id
          CROSS JOIN LATERAL jsonb_array_elements(raw.document->'publications') WITH ORDINALITY AS p(value,idx)
          {member_join}
          WHERE raw.document->'publications_meta'->>'status'='ok'
        ) '''
        source = 'FROM entries d CROSS JOIN LATERAL (SELECT d.value,d.idx) p'
        restriction = ' WHERE true' if group_by else ' WHERE d.copy_number=1'
    protocol, port = service_query(q)
    if sort == 'severity' and not assets_readable:
        sort = 'external'
    levels = load_vm_settings(db).weights.levels if sort == 'severity' or severity_filter else None
    # Numeric IP/service filters keep the page-first lookup, even on large inventories.
    name_search = bool(q.strip()) and not (port or protocol) and not ipv4(q.strip())
    global_hosts = expand_servers or sort in ('server', 'severity') or name_search
    if global_hosts:
        targets = """SELECT DISTINCT j.value->>'internal' FROM radar_nettrace_device raw
                     CROSS JOIN LATERAL jsonb_array_elements(raw.document->'publications') AS j(value)
                     WHERE raw.snapshot_id=:sid AND raw.document->'publications_meta'->>'status'='ok'"""
        prefix = (prefix.rstrip() + ', ' if prefix else 'WITH ') + host_ctes(
            targets, assets_readable, critical=levels.critical if levels else None, include_vm=vm_readable,
            with_alias=expand_servers, as_of=db.info.get('radar_as_of'))
        source += " LEFT JOIN publication_hosts h ON h.raw = p.value->>'internal'"
    if expand_servers:
        source += " LEFT JOIN LATERAL jsonb_array_elements(h.servers) AS member(value) ON true"
    if include_policy:
        source += ' LEFT JOIN radar_publication_access fa ON fa.device_row_id=d.id AND fa.publication_index=p.idx-1'
    clause = source + restriction
    if firewall_access:
        clause += " AND coalesce(fa.status,'unknown')=:firewall_access"
        params['firewall_access'] = firewall_access

    for name, value in [('external', external_ip), ('internal', internal_ip)]:
        if value.strip():
            clause += f" AND p.value->>'{name}' ILIKE :{name}"
            params[name] = _search_pattern(value)
    if firewall.strip():
        clause += ' AND (d.name ILIKE :firewall OR d.source_name ILIKE :firewall)' if members else ' AND d.name ILIKE :firewall'
        params['firewall'] = _search_pattern(firewall)
    if severity_filter and levels:
        score = "(member.value->>'host_score')::integer"
        if severity_filter == 'unknown':
            clause += " AND NOT coalesce(jsonb_exists(member.value,'host_score'),false)"
        elif severity_filter == 'clean':
            clause += f" AND jsonb_exists(member.value,'host_score') AND {score} IS NULL"
        else:
            params['min_score'], params['max_score'] = level_bounds(levels)[severity_filter]
            clause += f" AND {score} BETWEEN :min_score AND :max_score"
    transport = """(CASE lower(trim(p.value->>'protocol')) WHEN '6' THEN 'tcp' WHEN '17' THEN 'udp'
                    WHEN '1' THEN 'icmp' ELSE lower(trim(p.value->>'protocol')) END)"""
    if protocol_filter:
        clause += f" AND {transport} = :protocol_filter"
        params['protocol_filter'] = protocol_filter
    if protocol:
        clause += f" AND {transport} IN (:protocol, 'any')"
        params['protocol'] = protocol
    for port_param, value in (('port', port), ('port_filter', port_filter)):
        if value is None:
            continue
        clause += f" AND {transport} IN ('tcp','udp','any')" + """ AND (lower(p.value->>'ports') = 'any' OR EXISTS (
          SELECT 1 FROM regexp_split_to_table(p.value->>'ports', ',') AS token(value)
          CROSS JOIN LATERAL regexp_matches(trim(token.value), '^([0-9]{1,5})(?:-([0-9]{1,5}))?$') AS r(bounds)
          WHERE :port BETWEEN CAST(r.bounds[1] AS integer) AND CAST(COALESCE(r.bounds[2],r.bounds[1]) AS integer)
          AND CAST(r.bounds[1] AS integer) >= 1 AND CAST(COALESCE(r.bounds[2],r.bounds[1]) AS integer) <= 65535))""".replace(':port', ':' + port_param)
        params[port_param] = value
    if q.strip() and not (protocol or port):
        conditions = ["d.name ILIKE :q", "p.value->>'external' ILIKE :q", "p.value->>'internal' ILIKE :q",
                      "p.value->>'ports' ILIKE :q", "p.value->>'protocol' ILIKE :q"]
        if expand_servers:
            conditions.extend(["member.value->>'name' ILIKE :q", "member.value->>'alias' ILIKE :q"])
        elif name_search:
            conditions.append('EXISTS (SELECT 1 FROM unnest(h.names) AS host(name) WHERE host.name ILIKE :q)')
        if members and group_by:
            conditions.append('d.source_name ILIKE :q')
        elif members:
            conditions.append('EXISTS (SELECT 1 FROM roster r WHERE r.cluster=d.cluster AND r.name ILIKE :q)')
        clause += ' AND (' + ' OR '.join(conditions) + ')'
        params['q'] = _search_pattern(q)
    order = _publication_order(sort, direction, expand_servers)
    select_servers = ", coalesce(h.servers, '[]'::jsonb) AS servers" if global_hosts else ''
    if expand_servers:
        select_servers = ", CASE WHEN member.value IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(member.value - 'alias') END AS servers"
    if include_policy:
        select_servers += ', fa.data AS firewall_access'
    if group_by:
        page, total = grouped_page(db, prefix, clause, params, order, server_groups, select_servers, bool(members))
    else:
        rows = db.execute(text(prefix + 'SELECT d.id AS device_row_id,d.name AS device_name,d.device_id,'
                               'p.idx-1 AS publication_index,p.value AS publication,count(*) OVER () AS total'
                               + select_servers + ' ' + clause + ' ORDER BY ' + order + ' LIMIT :limit OFFSET :offset'), params).mappings()
        page = [dict(row) for row in rows]
        total = page[0]['total'] if page else 0
        for row in page:
            del row['total']
        if not page and offset:
            total = db.scalar(text(prefix + 'SELECT count(*) ' + clause), params)
    if not global_hosts:
        enrich_page(db, page, assets_readable)
    if include_policy and page:
        fill_legacy_ingress(db, page)
    if overview and page:
        _overview_destinations(db, access or {}, page)
    if assets_readable:
        hosts = [h for row in page for h in row['servers'] if h['source'] == 'asset']
        hosts.extend(h for row in page for dest in row.get('nginx_destination_hosts', [])
                     if not dest['ambiguous'] and (h := dest['server']) and h['source'] == 'asset')
        enrich_host_risk(db, hosts, include_vm=vm_readable, prescored=levels is not None and not overview, counts=overview)
    failed_device = "coalesce('cluster:' || (CAST(:members AS jsonb)->>device_id), 'device:' || device_id)" if members else 'device_id'
    incomplete = db.scalar(text(f"SELECT count(DISTINCT {failed_device}) FROM radar_nettrace_device WHERE snapshot_id=:sid "
                                "AND (document->'publications_meta'->>'status') IS DISTINCT FROM 'ok'"), params)
    if with_checks:
        latest_checks(db, snap, page)
    groups = summarize_groups(page) if group_by else []
    if overview and page:
        routes = [m for group in groups for m in group['mappings']] if group_by else page
        attach_observations(routes, scanfactory.host_snapshot(db))
    return {'configured': connection_ready(cfg), 'snapshot': {'id': snap.id, 'snapshot_set_id': snap.snapshot_set_id, 'collected_at': snap.collected_at, 'warnings': snap.warnings},
            'total': total, 'incomplete_devices': incomplete, 'items': [] if group_by else page,
            **({'groups': groups} if group_by else {})}


@router.get('/paths/publications/{device_row_id}/{publication_index}')
def publication_path(device_row_id: int, publication_index: int, db: DB, access: Rights) -> dict[str, Any]:
    cfg = db.get(NettraceConfig, 1)
    device = db.get(NettraceDevice, device_row_id)
    snap = saved_snapshot(db, cfg)
    if not device or not snap or device.snapshot_id != snap.id:
        raise HTTPException(409, 'Текущий снимок NetTrace изменился или недоступен. Обновите список публикаций.')
    pubs = device.document.get('publications', [])
    if publication_index < 0 or publication_index >= len(pubs) or device.document.get('publications_meta', {}).get('status') != 'ok':
        raise HTTPException(404, 'Публикация не найдена')
    pub = pubs[publication_index]
    rules = [r for r in device.document.get('rules', []) if r.get('id') and r.get('id') == pub.get('nat_rule_id')]
    rule = rules[0] if len(rules) == 1 else None
    catalog, _, warnings = nginx_catalog(db, access)
    candidates, more = nat_candidates(catalog, pub, rule)
    warnings += more
    if len(candidates) > MAX_CANDIDATES:
        warnings.append('Показаны первые 200 кандидатов; полный список больше. Уточните адрес и порт публикации.')
    if not candidates:
        warnings.append('nginx не сопоставлен. В текущих конфигах nginx и доступных данных Assets нет подходящего слушателя для этой публикации.')
    visible = candidates[:MAX_CANDIDATES]
    _enrich_path_assets(db, access, visible)
    return {'configured': connection_ready(cfg), 'device': {'id': device.device_id, 'name': clusters.display_name(db, cfg, device), 'source_name': device.name}, 'publication': pub, 'rule': rule,
            'snapshot': {'id': snap.id, 'snapshot_set_id': snap.snapshot_set_id, 'collected_at': snap.collected_at, 'policy': device.document.get('rules_meta', {}).get('snapshot')},
            'warnings': warnings + snap.warnings, 'candidates': visible, 'candidate_total': len(candidates)}


@router.get('/paths/nginx/{snapshot_id}/{site_index}')
def nginx_path(snapshot_id: int, site_index: int, db: DB, access: Rights, route_index: int | None = Query(None, ge=0)) -> dict[str, Any]:
    snapshot = db.get(RadarSnapshot, snapshot_id)
    doc = snapshot_document(snapshot, stored_only=bool(db.info.get('radar_package'))) if snapshot is not None else None
    if doc is None or not 0 <= site_index < len(doc['servers']):
        raise HTTPException(404, 'Виртуальный сервер nginx не найден')
    site = doc['servers'][site_index]
    routes = site.get('routes', [])
    if route_index is None:
        route_index = next((i for i, r in enumerate(routes) if r['match'] != '(server)'), 0)
    if not 0 <= route_index < len(routes):
        raise HTTPException(404, 'Маршрут nginx не найден')
    route = routes[route_index]
    target_rows = route.get('targets', [])
    catalog, assets, warnings = nginx_catalog(db, access, [t.get('host', '') for t in target_rows[:200]])
    current = db.get(RadarServer, snapshot.server_id)
    if current and current.latest_snapshot_id != snapshot.id:
        warnings.append('Открыт исторический снимок этого nginx. Следующие серверы сопоставляются с их текущими снимками.')
    if len(target_rows) > 200:
        warnings.append('Показаны первые 200 backend-узлов; остальные не раскрыты.')
    if not site.get('listen') or any(parse_listener(raw) is None for raw in site['listen']):
        warnings.append('Часть listen не определена или не поддерживается для автоматической IPv4/TCP-корреляции.')
    if any(s['name'] == 'internal' for s in route.get('settings', [])) or str(route['match']).startswith('@'):
        warnings.append('Маршрут internal или именованный: прямой внешний HTTP-запрос к нему не допускается; нужен внутренний переход nginx.')
    transport = str(route.get('destination', '')).split('://', 1)[0].lower()
    targets = []
    for target in target_rows[:200]:
        blocked = target.get('dynamic') or 'down' in target.get('parameters', '').split()
        # A UNIX socket is an application endpoint, never an nginx network listener.
        candidates = target_candidates(catalog, target, doc['hostname'], tls=transport in ('https', 'grpcs')) if transport in ('http', 'https', 'grpc', 'grpcs') else []
        asset, ambiguous = catalog_asset(assets, target.get('host', '')) if not target.get('dynamic') else (None, False)
        targets.append({**target, 'asset': asset, 'asset_ambiguous': ambiguous, 'candidates': candidates[:MAX_CANDIDATES], 'candidate_total': len(candidates), 'disabled': bool(blocked)})
    _enrich_path_assets(db, access, targets + [c for t in targets for c in t['candidates']])
    return {'snapshot_id': snapshot.id, 'server_id': snapshot.server_id, 'hostname': doc['hostname'],
            'imported_at': snapshot.imported_at, 'site': {'names': site.get('names', []), 'listen': site.get('listen', [])},
            'routes': [{'match': r['match'], 'destination': r['destination'], 'action': r['action'], 'file': r['file'], 'line': r['line']} for r in routes],
            'route_index': route_index, 'route': {k: v for k, v in route.items() if k != 'targets'}, 'targets': targets,
            'target_total': len(target_rows), 'warnings': warnings + doc.get('warnings', [])}
