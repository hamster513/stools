"""Parsed Radar inventory. Original nginx files, directives and NetTrace responses are excluded."""

from .source_types import Source


def _radar(key, label, tables, sql):
    return Source(key=key, area="radar", label=label, tables=tables, sql=sql)


def _nginx(key, label, select, joins, related="h.hostname"):
    return _radar(
        key,
        label,
        ("radar_snapshot", "radar_server"),
        f"""
        SELECT ({related})::text AS related, '/radar/nginx/'||s.id AS href,s.imported_at AS observed_at,
               s.id IS DISTINCT FROM h.latest_snapshot_id AS historical, {select}
        FROM radar_snapshot s JOIN radar_server h ON h.id=s.server_id {joins}
    """,
    )


def _nettrace(key, label, select, joins=""):
    return _radar(
        key,
        label,
        ("radar_nettrace_device", "radar_nettrace_snapshot", "radar_nettrace_config"),
        f"""
        SELECT s.collected_at AS observed_at,
               (s.id IS DISTINCT FROM cfg.latest_snapshot_id OR s.generation IS DISTINCT FROM cfg.generation) AS historical,
               {select}
        FROM radar_nettrace_device d JOIN radar_nettrace_snapshot s ON s.id=d.snapshot_id
        LEFT JOIN radar_nettrace_config cfg ON cfg.id=1 {joins}
    """,
    )


_CURRENT_DEVICE = "s.id=cfg.latest_snapshot_id AND s.generation=cfg.generation"
_DEVICE_HREF = (
    f"CASE WHEN {_CURRENT_DEVICE} THEN '/radar/nettrace?device='||d.id ELSE '/radar/nettrace' END"
)
_SITES = (
    "CROSS JOIN LATERAL jsonb_array_elements(s.document->'servers') WITH ORDINALITY site(item,pos)"
)
_SERVERS = "ARRAY(SELECT jsonb_array_elements_text(site.item->'names'))"
_LISTEN = "ARRAY(SELECT jsonb_array_elements_text(site.item->'listen'))"
_LISTEN_ALIASES = r"""ARRAY(
    SELECT DISTINCT identifier FROM jsonb_array_elements_text(site.item->'listen') line
    CROSS JOIN LATERAL (SELECT split_part(btrim(line),' ',1) AS endpoint) ep
    CROSS JOIN LATERAL (VALUES (ep.endpoint),
        (substring(ep.endpoint from '^([0-9.]+):[0-9]+$')),
        (substring(ep.endpoint from '^\[([0-9A-Fa-f:]+)\]')),
        (substring(ep.endpoint from ':([0-9]+)$'))
    ) t(identifier) WHERE nullif(identifier,'') IS NOT NULL)"""
_BACKENDS = """concat_ws(' ',h.hostname,(SELECT string_agg(concat_ws(' ',t->>'host',t->>'port'),' ')
               FROM jsonb_array_elements(r.item->'targets') t))"""


RADAR_SOURCES = (
    _radar(
        "radar-nginx",
        "Серверы nginx",
        ("radar_server", "radar_snapshot", "radar_address_binding"),
        """
        SELECT h.id::text AS key, h.hostname::text AS title,ARRAY[h.hostname]::text[]||
               ARRAY(SELECT jsonb_array_elements_text(a.addresses)) AS aliases,
               coalesce('/radar/nginx/'||s.id,'/radar/nginx') AS href,s.imported_at AS observed_at
        FROM radar_server h LEFT JOIN radar_snapshot s ON s.id=h.latest_snapshot_id
        LEFT JOIN radar_address_binding a ON a.server_id=h.id
    """,
    ),
    _nginx(
        "radar-nginx-sites",
        "Виртуальные серверы nginx",
        f"""
        concat(s.id,':',site.pos) AS key,
        coalesce(nullif(site.item->'names'->>0,''),h.hostname||' · '||site.pos) AS title,
        {_SERVERS}||{_LISTEN_ALIASES} AS aliases,array_to_string({_LISTEN},' ') AS body
    """,
        _SITES,
    ),
    _nginx(
        "radar-nginx-routes",
        "Маршруты nginx",
        f"""
        concat(s.id,':',site.pos,':',r.pos) AS key,
        concat_ws(' ',coalesce(nullif(site.item->'names'->>0,''),h.hostname),coalesce(nullif(r.item->>'match',''),'/')) AS title,
        {_SERVERS}||ARRAY[r.item->>'match']::text[] AS aliases,
        concat_ws(' ',r.item->>'action',array_to_string({_LISTEN},' ')) AS body
    """,
        _SITES
        + " CROSS JOIN LATERAL jsonb_array_elements(site.item->'routes') WITH ORDINALITY r(item,pos)",
        _BACKENDS,
    ),
    _nginx(
        "radar-nginx-streams",
        "Потоки nginx",
        """
        concat(s.id,':',r.pos) AS key,concat_ws(' · ',h.hostname,'stream',r.item->'listen'->>0) AS title,
        ARRAY(SELECT jsonb_array_elements_text(r.item->'listen')) AS aliases
    """,
        "CROSS JOIN LATERAL jsonb_array_elements(s.document->'streams') WITH ORDINALITY r(item,pos)",
        _BACKENDS,
    ),
    _nettrace(
        "radar-devices",
        "Устройства NetTrace",
        f"""
        d.id::text AS key,coalesce(nullif(d.name,''),d.device_id) AS title,ARRAY[d.device_id,d.name]::text[] AS aliases,
        {_DEVICE_HREF} AS href
    """,
    ),
    _nettrace(
        "radar-interfaces",
        "Интерфейсы NetTrace",
        f"""
        concat(d.id,':',i.pos) AS key,coalesce(nullif(i.item->>'name',''),'Интерфейс #'||i.pos) AS title,
        ARRAY[i.item->>'name',i.item->>'ip',i.item->>'network',i.item->>'subnet']::text[] AS aliases,
        concat_ws(' ',i.item->>'zone',i.item->>'zone_class') AS body,d.name::text AS related,{_DEVICE_HREF} AS href
    """,
        "CROSS JOIN LATERAL jsonb_array_elements(d.document->'interfaces') WITH ORDINALITY i(item,pos)",
    ),
    _nettrace(
        "radar-nat",
        "Правила NAT",
        rf"""
        concat(d.id,':',r.pos) AS key,
        concat_ws(' · ','NAT',nullif(r.item->>'id',''),r.item->>'type',r.item->>'service') AS title,
        ARRAY[r.item->>'id']::text[] || sides.addresses AS aliases,
        concat_ws(' ',r.item->>'type',r.item->>'service',r.item->>'interface',sides.objects) AS body,
        d.name::text AS related, {_DEVICE_HREF}||CASE WHEN {_CURRENT_DEVICE} THEN coalesce('&rule='||
                 regexp_replace(encode(convert_to(r.item->>'id','UTF8'),'hex'),'(..)','%\1','g'),'') ELSE '' END AS href
    """,
        """
        CROSS JOIN LATERAL jsonb_array_elements(d.document->'rules') WITH ORDINALITY r(item,pos)
        CROSS JOIN LATERAL (
            SELECT coalesce(array_agg(DISTINCT a.ip) FILTER (WHERE a.ip IS NOT NULL),'{}'::text[]) AS addresses,
                   string_agg(DISTINCT p.object->>'value',' ') AS objects
            FROM (VALUES (r.item#>'{source,original}'),(r.item#>'{source,translated}'),
                         (r.item#>'{destination,original}'),(r.item#>'{destination,translated}')) p(object)
            LEFT JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(p.object->'addresses')='array'
                         THEN p.object->'addresses' ELSE '[]'::jsonb END) a(ip) ON TRUE
        ) sides
    """,
    ),
    _nettrace(
        "radar-publications",
        "Сетевые публикации",
        f"""
        concat(d.id,':',p.pos) AS key,
        concat_ws(' → ',coalesce(nullif(p.item->>'external',''),'Публикация #'||p.pos),nullif(p.item->>'internal','')) AS title,
        ARRAY[p.item->>'external',p.item->>'internal',p.item->>'nat_rule_id']::text[]
            ||regexp_split_to_array(coalesce(p.item->>'ports',''),', *') AS aliases,
        concat_ws(' ',p.item->>'protocol',p.item->>'ports',p.item->>'kind',p.item->>'ingress_interface') AS body,
        d.name::text AS related,CASE WHEN s.id=cfg.latest_snapshot_id AND s.generation=cfg.generation
                        AND d.document#>>'{{publications_meta,status}}'='ok'
                    THEN '/radar/access/'||d.id||'/'||(p.pos-1) ELSE {_DEVICE_HREF} END AS href
    """,
        "CROSS JOIN LATERAL jsonb_array_elements(d.document->'publications') WITH ORDINALITY p(item,pos)",
    ),
    _radar(
        "radar-flows",
        "Сохранённые расчёты NetTrace",
        ("radar_nettrace_evaluation",),
        """
        SELECT id::text AS key,concat_ws(' → ',coalesce(nullif(request#>>'{source,address}',''),'Расчёт #'||id),
                   nullif(concat_ws(':',request#>>'{destination,address}',request#>>'{destination,port}'),'')) AS title,
               ARRAY[request#>>'{source,address}',request#>>'{destination,address}',request#>>'{destination,port}']::text[] AS aliases,
               concat_ws(' ',verdict,request->>'protocol',request#>>'{source,entry_interface}') AS body,
               request#>>'{source,entry_device_id}' AS related,coalesce(finished_at,created_at) AS observed_at,
               true AS historical,'/radar/nettrace/'||id AS href FROM radar_nettrace_evaluation
    """,
    ),
    _radar(
        "radar-scanfactory",
        "Хосты ScanFactory",
        ("app_setting",),
        """
        WITH hosts AS MATERIALIZED (
            SELECT value_json::jsonb AS saved,updated_at FROM app_setting WHERE key='radar.scanfactory.hosts'
        )
        SELECT DISTINCT ip.address AS key,ip.address AS title,ARRAY[ip.address]::text[] AS aliases,
               hosts.saved->>'project' AS related,hosts.updated_at AS observed_at,'/radar/scanfactory'::text AS href
        FROM hosts CROSS JOIN LATERAL jsonb_array_elements_text(hosts.saved->'ips') ip(address)
        WHERE ip.address ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'
    """,
    ),
)
