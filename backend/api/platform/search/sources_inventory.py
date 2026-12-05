"""Permitted inventory and identity facts, as exposed by the Assets module."""

from api.modules.assets.services.read_model import VERSION as ASSET_READ_VERSION

from .source_types import Source
from .sources_inventory_directory import DIRECTORY_SOURCES
from .sources_inventory_radar import RADAR_SOURCES


def _asset(key, label, tables, sql):
    return Source(key=key, area="assets", label=label, tables=tables, sql=sql)


def _url_param(expression):
    # Encode UTF-8 bytes, including reserved query delimiters in product or account names.
    return rf"regexp_replace(encode(convert_to({expression}, 'UTF8'), 'hex'), '(..)', '%\1', 'g')"


_PRODUCT_LINK = (
    "'/assets/software?vendor=' || "
    + _url_param("v.vendor_key")
    + " || '&product=' || "
    + _url_param("v.product_key")
)
_SOFTWARE_SNAP = """
    SELECT s.id, s.server_id, s.collected_at,
           row_number() OVER (PARTITION BY s.server_id ORDER BY s.collected_at DESC, s.id DESC) AS pos
    FROM ksc_snapshot s
"""

SOURCES = (
    _asset(
        "asset-host",
        "Хосты",
        ("asset", "asset_observation", "network"),
        """
        SELECT a.id::text AS key, coalesce(nullif(a.name,''),nullif(a.fqdn,''),nullif(a.ip,''),'Хост #'||a.id) AS title,
               ARRAY[a.name,a.fqdn,a.ip,a.name_key]::text[]
                   || ARRAY(SELECT jsonb_array_elements_text(a.preserved_ips)) AS aliases,
               concat_ws(' ',a.domain,a.os,a.criticality,array_to_string(ARRAY(
                   SELECT jsonb_array_elements_text(a.tags)), ' '),a.note) AS body,
               concat_ws(' ',n.cidr,n.title,n.site,n.zone) AS related,
               'host:'||a.id AS entity_id, '/assets/list?asset='||a.id AS href,
               coalesce(a.last_seen,a.updated_at) AS observed_at, coalesce(o.gone,false) AS historical
        FROM asset a LEFT JOIN network n ON n.id=a.network_id
        LEFT JOIN (SELECT asset_id,bool_and(gone_at IS NOT NULL) AS gone FROM asset_observation GROUP BY asset_id) o
               ON o.asset_id=a.id
        WHERE a.merged_into IS NULL
    """,
    ),
    _asset(
        "asset-discrepancies",
        "Расхождения инвентаризации",
        (
            "asset_read_finding",
            "asset_read_state",
            "asset_read_dirty",
            "platform_data_revision",
            "asset",
        ),
        f"""
        SELECT concat(f.asset_id,':',f.ordinal) AS key,
               concat_ws(' · ',coalesce(nullif(f.payload->>'text',''),f.code),nullif(a.name,'')) AS title,
               ARRAY[f.key,f.code]::text[] AS aliases,concat_ws(' ',f.payload->>'source',f.payload->>'field',
               f.payload->>'value',f.payload->>'current') AS body,concat_ws(' ',a.name,a.fqdn,a.ip) AS related,
               'host:'||a.id AS entity_id,'/assets/list?asset='||a.id AS href,st.calculated_at AS observed_at,
               (st.version<>{ASSET_READ_VERSION} OR st.revision<>coalesce(rev.revision,0)
                OR now() NOT BETWEEN st.calculated_at AND st.valid_until
                OR EXISTS(SELECT 1 FROM asset_read_dirty dirty WHERE dirty.asset_id IN (0,a.id))) AS historical
        FROM asset_read_state st JOIN asset_read_finding f ON f.generation=st.generation
        JOIN asset a ON a.id=f.asset_id AND a.merged_into IS NULL
        LEFT JOIN platform_data_revision rev ON rev.module='assets' WHERE st.id=1
        """,
    ),
    _asset(
        "asset-observation",
        "Наблюдения хостов",
        ("asset_observation", "asset"),
        """
        SELECT o.id::text AS key, coalesce(nullif(o.fqdn,''),nullif(o.name,''),nullif(o.ip,''),o.source_key) AS title,
               ARRAY[o.name,o.fqdn,o.ip,o.source_key]::text[] || ARRAY(SELECT jsonb_array_elements_text(o.ips)) AS aliases,
               concat_ws(' ',o.source,o.domain,o.os) AS body, concat_ws(' ',a.name,a.fqdn,a.ip) AS related,
               'host:'||a.id AS entity_id, '/assets/list?asset='||a.id AS href, o.seen_at AS observed_at,
               o.gone_at IS NOT NULL AS historical
        FROM asset_observation o JOIN asset a ON a.id=o.asset_id
        WHERE a.merged_into IS NULL AND o.source <> 'inventoryfeed'
    """,
    ),
    _asset(
        "asset-inventoryfeed",
        "InventoryFeed",
        ("asset_observation", "asset"),
        """
        SELECT o.id::text AS key, coalesce(nullif(o.fqdn,''),nullif(o.name,''),nullif(o.ip,''),o.source_key) AS title,
               ARRAY[o.name,o.fqdn,o.ip,o.source_key,o.extra->'fields'->>'Name']::text[]
                   || ARRAY(SELECT jsonb_array_elements_text(o.ips)) AS aliases,
               concat_ws(' ',o.os,'InventoryFeed',o.extra->'fields'->>'CIE build',o.extra->'fields'->>'OS type',
                   o.extra->'fields'->>'HW Type',o.extra->'fields'->>'Primary role',o.extra->'fields'->>'Status',
                   o.extra->'fields'->>'Criticality',o.extra->'fields'->>'Location',o.extra->'fields'->>'Zone',
                   o.extra->'fields'->>'Infrastructure group',o.extra->'fields'->>'ESX cluster name',
                   (SELECT string_agg(concat_ws(' ',r->>'Name',r->>'HostName',r->>'CIEbuild',r->>'OStype',
                          r->>'Itemtype',r->>'PrimaryRole'),' ') FROM jsonb_array_elements(
                        CASE WHEN jsonb_typeof(o.extra->'rows')='array' THEN o.extra->'rows' ELSE '[]'::jsonb END) r)) AS body,
               concat_ws(' ',a.name,a.fqdn,o.extra->'fields'->>'Owner group',o.extra->'fields'->>'Primary owner',
                          o.extra->'fields'->>'Secondary owner') AS related,
               'host:'||a.id AS entity_id, '/assets/list?asset='||a.id AS href, o.seen_at AS observed_at,
               o.gone_at IS NOT NULL AS historical
        FROM asset_observation o JOIN asset a ON a.id=o.asset_id WHERE o.source='inventoryfeed' AND a.merged_into IS NULL
    """,
    ),
    _asset(
        "asset-user",
        "Пользователи",
        ("asset_user", "asset_user_observation"),
        """
        SELECT u.id::text AS key, coalesce(nullif(u.display_name,''),nullif(u.sam,''),nullif(u.upn,''),nullif(u.sid,''),
                   'Пользователь #'||u.id) AS title,
               ARRAY[u.sam,u.upn,u.sid,u.name_key,u.display_name,
                     CASE WHEN u.domain<>'' THEN u.domain||chr(92)||u.sam END]::text[] AS aliases,
               concat_ws(' ',u.domain,CASE WHEN u.local THEN 'локальный' ELSE 'доменный' END,
                         CASE WHEN u.privileged THEN 'привилегированный' END, u.note) AS body,
               'user:'||u.id AS entity_id, '/assets/users?user='||u.id AS href, coalesce(u.last_seen,u.updated_at) AS observed_at,
               coalesce(o.gone,false) AS historical
        FROM asset_user u LEFT JOIN (
            SELECT user_id,bool_and(gone_at IS NOT NULL) AS gone FROM asset_user_observation GROUP BY user_id
        ) o ON o.user_id=u.id WHERE u.merged_into IS NULL
    """,
    ),
    _asset(
        "asset-user-observation",
        "Наблюдения учётных записей",
        ("asset_user_observation", "asset_user"),
        """
        SELECT o.id::text AS key,coalesce(nullif(u.sam,''),nullif(u.upn,''),nullif(u.sid,''),'Пользователь #'||u.id)
                   ||' · '||o.source AS title,
               ARRAY[o.source_key,CASE WHEN o.source='ad' THEN o.data->>'mail' END,
                     CASE WHEN o.source='ad' THEN o.data->>'dn' END]::text[] AS aliases,
               concat_ws(' ',u.domain,o.source) AS body,CASE WHEN o.source='ad' THEN
                   concat_ws(' ',o.data->>'manager_name',o.data->>'manager') END AS related,
               'user:'||u.id AS entity_id,'/assets/users?user='||u.id AS href,o.seen_at AS observed_at,
               o.gone_at IS NOT NULL AS historical
        FROM asset_user_observation o JOIN asset_user u ON u.id=o.user_id WHERE u.merged_into IS NULL
        """,
    ),
    _asset(
        "asset-user-host",
        "Связи пользователей с хостами",
        ("asset_user_host", "asset_user", "asset"),
        """
        SELECT l.id::text AS key,
               coalesce(nullif(u.sam,''),nullif(u.upn,''),nullif(u.sid,''),'#'||u.id)||' — '||
               coalesce(nullif(a.fqdn,''),nullif(a.name,''),nullif(a.ip,''),'#'||a.id) AS title,
               concat_ws(' ',l.kind,l.source) AS body,
               concat_ws(' ',u.display_name,u.sid,u.upn,u.sam,a.name,a.fqdn,a.ip) AS related,
               'user:'||u.id AS entity_id, '/assets/users?user='||u.id AS href,
               l.seen_at AS observed_at, l.gone_at IS NOT NULL AS historical
        FROM asset_user_host l JOIN asset_user u ON u.id=l.user_id JOIN asset a ON a.id=l.asset_id
        WHERE u.merged_into IS NULL AND a.merged_into IS NULL
    """,
    ),
    _asset(
        "asset-group",
        "Группы",
        ("asset_group", "asset"),
        """
        SELECT g.id::text AS key, coalesce(nullif(g.name,''),nullif(g.sid,''),'Группа #'||g.id) AS title,
               ARRAY[g.name,g.sid,g.group_key]::text[] AS aliases,
               concat_ws(' ',g.domain,g.os_family,g.description,CASE WHEN g.local THEN 'локальная' ELSE 'доменная' END) AS body,
               concat_ws(' ',a.name,a.fqdn,a.ip) AS related, 'group:'||g.id AS entity_id,
               '/assets/groups?id='||g.id AS href, coalesce(g.last_seen,g.updated_at) AS observed_at,
               g.gone_at IS NOT NULL AS historical
        FROM asset_group g LEFT JOIN asset a ON a.id=g.host_asset_id
    """,
    ),
    _asset(
        "asset-members",
        "Участники групп",
        ("asset_group_member", "asset_group"),
        """
        WITH members AS (
            SELECT m.*, (row_number() OVER (PARTITION BY group_id ORDER BY id)-1)/128 AS part FROM asset_group_member m
        ), batches AS (
            SELECT group_id,part,string_agg(concat_ws(' ',member_name,member_sid,member_domain,member_kind,source),
                   ' · ' ORDER BY id) AS names FROM members GROUP BY group_id,part
        )
        SELECT concat(g.id,':',m.part) AS key, 'Участники · '||coalesce(nullif(g.name,''),g.group_key)
                   ||CASE WHEN m.part>0 THEN ' · '||(m.part+1) ELSE '' END AS title,
               concat_ws(' ',g.domain,g.sid) AS body,m.names AS related,
               'group:'||g.id AS entity_id, '/assets/groups?id='||g.id AS href,
               coalesce(g.last_seen,g.updated_at) AS observed_at, g.gone_at IS NOT NULL AS historical
        FROM batches m JOIN asset_group g ON g.id=m.group_id
    """,
    ),
    _asset(
        "asset-user-groups",
        "Членство пользователей в группах AD",
        ("asset_user_group", "asset_user", "asset_user_observation"),
        """
        WITH membership AS (
            SELECT m.*, (row_number() OVER (PARTITION BY user_id,direct ORDER BY id)-1)/128 AS part FROM asset_user_group m
        ), batches AS (
            SELECT user_id,direct,part,string_agg(concat_ws(' ',group_name,group_sid),' · ' ORDER BY id) AS names
            FROM membership GROUP BY user_id,direct,part
        )
        SELECT concat(u.id,':',m.direct,':',m.part) AS key,
               concat_ws(' · ',CASE WHEN m.direct THEN 'Прямые группы' ELSE 'Вложенные группы' END,
                     coalesce(nullif(u.sam,''),nullif(u.upn,''),'#'||u.id),CASE WHEN m.part>0 THEN (m.part+1)::text END) AS title,
               concat_ws(' ',u.sid,u.upn,u.display_name) AS body,m.names AS related,
               'user:'||u.id AS entity_id, '/assets/users?user='||u.id AS href, o.seen AS observed_at,
               coalesce(o.gone,false) AS historical
        FROM batches m JOIN asset_user u ON u.id=m.user_id LEFT JOIN (
            SELECT user_id,max(seen_at) AS seen,bool_and(gone_at IS NOT NULL) AS gone
            FROM asset_user_observation WHERE source='ad' GROUP BY user_id
        ) o ON o.user_id=u.id WHERE u.merged_into IS NULL
    """,
    ),
    _asset(
        "asset-gpo",
        "Права групп по GPO",
        ("asset_group_gpo",),
        """
        SELECT p.id::text AS key, coalesce(nullif(p.gpo_name,''),nullif(p.gpo_dn,''),'GPO #'||p.id) AS title,
               ARRAY[p.gpo_name,p.gpo_dn]::text[] AS aliases, concat_ws(' ',p.domain,p.action,p.via) AS body,
               concat_ws(' ',p.group_name,p.group_sid,p.local_group,p.local_group_sid,
                          array_to_string(ARRAY(SELECT jsonb_array_elements_text(p.hosts)),' ')) AS related,
               '/assets/groups'::text AS href, p.seen_at AS observed_at FROM asset_group_gpo p
    """,
    ),
    _asset(
        "asset-network",
        "Сети",
        ("network",),
        """
        SELECT id::text AS key, concat_ws(' · ',cidr,nullif(title,'')) AS title,
               ARRAY[cidr,title]::text[] AS aliases,
               concat_ws(' ',description,zone,site,owner,origin,origin_key,CASE WHEN vlan IS NOT NULL THEN 'VLAN '||vlan END,
                   array_to_string(ARRAY(SELECT jsonb_array_elements_text(tags)),' '),
                   array_to_string(ARRAY(SELECT jsonb_array_elements_text(implicit_tags)),' ')) AS body,
               '/assets/networks?id='||id AS href, coalesce(origin_seen_at,updated_at) AS observed_at FROM network
    """,
    ),
    _asset(
        "asset-zone",
        "Зоны сети",
        ("asset_zone",),
        """
        SELECT name::text AS key, coalesce(nullif(title,''),name)::text AS title, ARRAY[name,title]::text[] AS aliases,
               concat_ws(' ',placement,description,CASE WHEN internet_facing THEN 'интернет' END,
                         CASE WHEN confidential THEN 'конфиденциальная' END) AS body,
               '/assets/networks'::text AS href FROM asset_zone
    """,
    ),
    _asset(
        "asset-network-rule",
        "Правила зон сети",
        ("network_zone_rule",),
        """
        SELECT id::text AS key, concat_ws(' · ',zone,value) AS title, ARRAY[value,zone]::text[] AS aliases,
               concat_ws(' ',match,note) AS body, '/assets/networks?tab=rules'::text AS href,
               updated_at AS observed_at FROM network_zone_rule
    """,
    ),
    _asset(
        "asset-external-domain",
        "Внешние домены",
        ("asset_external_domain", "asset_external_domain_ip"),
        """
        SELECT d.name::text AS key,d.name::text AS title, ARRAY[d.name]::text[] ||
               ARRAY(SELECT i.address::text FROM asset_external_domain_ip i WHERE i.domain=d.name ORDER BY i.address) AS aliases,
               '/assets/external-domains'::text AS href,d.verified_at AS observed_at FROM asset_external_domain d
    """,
    ),
    _asset(
        "asset-public-dns",
        "Публичные записи DNS",
        ("asset_external_domain",),
        """
        SELECT concat(d.name,':',rr.key) AS key,concat_ws(' ',rr.item->>'type',rr.item->>'owner') AS title,
               ARRAY[rr.item->>'owner',rr.item->>'canonical']::text[] || ARRAY(
                   SELECT DISTINCT CASE
                       WHEN rr.item->>'type' IN ('A','AAAA','NS','CNAME') AND jsonb_typeof(v)='string' THEN v#>>'{}'
                       WHEN rr.item->>'type'='MX' THEN v->>'host'
                       WHEN rr.item->>'type'='SOA' THEN v->>'primary' END
                   FROM jsonb_array_elements(rr.item->'values') v) AS aliases,
               concat_ws(' ',rr.item->>'type',d.dns->>'zone',rr.item->>'status') AS body,d.name AS related,
               '/assets/external-domains'::text AS href,
               CASE WHEN pg_input_is_valid(rr.item->>'at','timestamptz') THEN (rr.item->>'at')::timestamptz
                    ELSE d.checked_at END AS observed_at,rr.item->>'status'='error' AS historical
        FROM asset_external_domain d CROSS JOIN LATERAL jsonb_each(d.dns->'records') rr(key,item)
        WHERE rr.item->>'type' IN ('A','AAAA','NS','CNAME','MX','SOA')
        """,
    ),
    Source(
        key="asset-domain-nginx",
        area="assets",
        label="Внешние домены на nginx",
        requires=("radar",),
        tables=("asset_external_domain", "radar_snapshot"),
        sql="""
        SELECT concat(d.name,':',src->>'snapshot_id') AS key,'Публикация · '||d.name AS title,
               src->>'hostname' AS related, '/radar/nginx/'||s.id AS href,d.checked_at AS observed_at
        FROM asset_external_domain d CROSS JOIN LATERAL jsonb_array_elements(d.sources) src
        JOIN radar_snapshot s ON s.id::text=src->>'snapshot_id'
        """,
    ),
    _asset(
        "asset-link-group",
        "Связанные хосты и VIP",
        ("asset_host_link_group", "asset_host_link_member", "asset_host_endpoint", "asset"),
        """
        SELECT g.id::text AS key, coalesce(nullif(g.name,''),'Связанные хосты #'||g.id) AS title,
               ARRAY(SELECT e.address::text FROM asset_host_endpoint e WHERE e.group_id=g.id
                     UNION SELECT e.target_ip::text FROM asset_host_endpoint e WHERE e.group_id=g.id AND e.target_ip<>'') AS aliases,
               g.note::text AS body, m.names AS related, '/assets/list'||coalesce('?asset='||m.host,'') AS href,
               g.updated_at AS observed_at
        FROM asset_host_link_group g LEFT JOIN (
            SELECT m.group_id,string_agg(concat_ws(' ',a.name,a.fqdn,a.ip),' ') AS names,min(a.id) AS host
            FROM asset_host_link_member m JOIN asset a ON a.id=m.asset_id WHERE a.merged_into IS NULL GROUP BY m.group_id
        ) m ON m.group_id=g.id
    """,
    ),
    _asset(
        "asset-software",
        "Каталог ПО",
        ("ksc_software_catalog_version", "ksc_snapshot"),
        f"""
        WITH snapshots AS ({_SOFTWARE_SNAP}),
        latest AS (SELECT DISTINCT ON (s.server_id,v.vendor_key,v.product_key,v.version)
                v.id,s.server_id,s.collected_at,s.pos
            FROM ksc_software_catalog_version v JOIN snapshots s ON s.id=v.snapshot_id
            ORDER BY s.server_id,v.vendor_key,v.product_key,v.version,s.collected_at DESC,s.id DESC,v.id DESC)
        SELECT v.id::text AS key,concat_ws(' ',nullif(v.product_key,''),nullif(v.version,''),nullif(v.publisher,'')) AS title,
               ARRAY[v.product_key,v.vendor_key,v.version]::text[]||v.search_terms AS aliases,
               concat_ws(' ',v.publisher,cardinality(v.host_ids),'хостов') AS body,
               {_PRODUCT_LINK} AS href,s.collected_at AS observed_at,s.pos>1 AS historical
        FROM latest s JOIN ksc_software_catalog_version v ON v.id=s.id
    """,
    ),
    _asset(
        "asset-software-hosts",
        "Установленное ПО и хосты",
        ("ksc_software_catalog_version", "ksc_host", "ksc_snapshot", "asset_observation", "asset"),
        f"""
        WITH snapshots AS ({_SOFTWARE_SNAP}),
        membership AS (
            SELECT i.host_id,v.snapshot_id,v.id AS version_id,v.product_key,v.publisher,v.version,
                   (row_number() OVER (PARTITION BY i.host_id ORDER BY v.product_key,v.version,v.id)-1)/256 AS part
            FROM snapshots s JOIN ksc_software_catalog_version v ON v.snapshot_id=s.id
            CROSS JOIN LATERAL unnest(v.host_ids) i(host_id) WHERE s.pos=1
        ), batches AS (
            SELECT host_id,snapshot_id,part,
                   string_agg(concat_ws(' ',publisher,product_key,version),' · ' ORDER BY product_key,version,version_id) AS products
            FROM membership GROUP BY host_id,snapshot_id,part
        )
        SELECT concat(h.id,':',b.part) AS key, concat_ws(' · ','ПО на '||
               coalesce(nullif(h.fqdn,''),nullif(h.name,''),nullif(h.ip,''),h.host_id),
               CASE WHEN count(*) OVER (PARTITION BY h.id)>1 THEN (b.part+1)::text END) AS title,
               ARRAY[h.fqdn,h.name,h.ip,h.host_id]::text[] AS aliases,b.products AS related,
               CASE WHEN a.id IS NOT NULL THEN 'host:'||a.id END AS entity_id,
               coalesce('/assets/list?asset='||a.id,'/assets/software') AS href,s.collected_at AS observed_at
        FROM batches b JOIN ksc_host h ON h.id=b.host_id AND h.snapshot_id=b.snapshot_id JOIN snapshots s ON s.id=b.snapshot_id
        LEFT JOIN asset_observation o ON o.source='ksc' AND o.source_key=concat(s.server_id,':',h.host_id) AND o.gone_at IS NULL
        LEFT JOIN asset a ON a.id=o.asset_id AND a.merged_into IS NULL
    """,
    ),
    _asset(
        "asset-harbor-image",
        "Образы Harbor",
        ("vm_image",),
        """
        SELECT id::text AS key,project||'/'||repository AS title, ARRAY[digest,project||'/'||repository]::text[]
                   ||ARRAY(SELECT jsonb_array_elements_text(tags::jsonb))
                   ||ARRAY(SELECT json_array_elements_text(runtime_ids)) AS aliases,
               concat_ws(' ',project,repository,platform,artifact_kind) AS body,
               '/assets/container-images?source=harbor&image='||id AS href,synced_at AS observed_at FROM vm_image
    """,
    ),
    _asset(
        "asset-docker-image",
        "Образы Docker",
        ("vm_docker_image",),
        """
        SELECT id::text AS key,coalesce(nullif(title,''),nullif(image_id,''),'Образ #'||id) AS title,
               ARRAY[image_id,image_key]::text[]||ARRAY(SELECT json_array_elements_text(tags)) AS aliases,
               concat_ws(' ',platform,status) AS body,(SELECT string_agg(concat_ws(' ',h->>'hostname',h->>'ip'),' ')
                   FROM json_array_elements(details->'hosts') h) AS related,
               '/assets/container-images?source=mp_vm&image='||id AS href,collected_at AS observed_at FROM vm_docker_image
    """,
    ),
    _asset(
        "asset-container",
        "Контейнеры и порты",
        ("vm_docker_image",),
        """
        SELECT concat(d.id,':',h.pos,':',c.pos) AS key,
               coalesce(nullif(c.item->>'name',''),nullif(c.item->>'id',''),'Контейнер #'||c.pos) AS title,
               ARRAY[c.item->>'name',c.item->>'id']::text[] || ARRAY(
                   SELECT DISTINCT p.item->>f FROM json_array_elements(c.item->'ports') p(item)
                   CROSS JOIN (VALUES ('container_port'),('host_ports')) t(f) WHERE p.item->>f<>'') AS aliases,
               concat_ws(' ',c.item->>'status',(SELECT string_agg(concat_ws(' ',p->>'protocol',p->>'container_port',
                        p->>'host_ports'),' ') FROM json_array_elements(c.item->'ports') p)) AS body,
               concat_ws(' ',h.item->>'hostname',h.item->>'ip',d.title,d.image_id) AS related,
               '/assets/container-images?source=mp_vm&image='||d.id AS href,d.collected_at AS observed_at
        FROM vm_docker_image d CROSS JOIN LATERAL json_array_elements(d.details->'hosts') WITH ORDINALITY h(item,pos)
        CROSS JOIN LATERAL json_array_elements(h.item->'containers') WITH ORDINALITY c(item,pos)
    """,
    ),
    *DIRECTORY_SOURCES,
    *RADAR_SOURCES,
)
