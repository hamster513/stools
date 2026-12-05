"""Searchable SIEM objects, including the retained last-logon relationships."""
from .source_types import Source
from .sources_intel_links import query_value

SOURCES = (
    Source(
        key="siem.snapshot", area="siem", label="Снимки базы знаний SIEM", tables=("snapshot",),
        sql="""
            SELECT id::text AS key,coalesce(nullif(filename,''),'Снимок SIEM #' || id) AS title,
                   ARRAY[sha256,kb_version,taxonomy_version]::text[] AS aliases,
                   concat_ws(' · ',source_type,'Правил: ' || rule_count,'Находок: ' || finding_count) AS body,
                   '/siem/snapshots/' || id || '/overview' AS href,created_at AS observed_at,
                   id<>(SELECT max(id) FROM snapshot) AS historical FROM snapshot
        """,
    ),
    Source(
        key="siem.rule", area="siem", label="Правила корреляции SIEM",
        tables=("rule", "snapshot", "attack_markup", "rule_msgid", "rule_field", "rule_table_ref", "rule_filter_ref"),
        sql=f"""
            WITH refs AS (
                SELECT snapshot_id,rule_uuid,msgid AS value FROM rule_msgid
                UNION ALL SELECT snapshot_id,rule_uuid,field FROM rule_field
                UNION ALL SELECT snapshot_id,rule_uuid,table_name FROM rule_table_ref
                UNION ALL SELECT snapshot_id,rule_uuid,filter_name FROM rule_filter_ref
            ), refs_by_rule AS (
                SELECT snapshot_id,rule_uuid,string_agg(DISTINCT value,' ' ORDER BY value) AS names
                FROM refs GROUP BY snapshot_id,rule_uuid
            )
            SELECT r.id::text AS key,coalesce(nullif(r.name,''),nullif(r.title_ru,''),r.uuid) AS title,
                   ARRAY[r.uuid,r.object_id,r.title_ru,r.title_en,r.type_id_cat,r.type_id_group,r.type_id_num]::text[] AS aliases,
                   concat_ws(' · ',r.description_ru,r.description_en,r.origin,r.author,r.parse_status) AS body,
                   concat_ws(' ',refs.names,m.group_name,
                       (SELECT string_agg(technique_id,' ' ORDER BY technique_id)
                        FROM jsonb_to_recordset(m.techniques_json::jsonb) AS t(technique_id text))) AS related,
                   '/siem/snapshots/' || s.id || '/rules?uuid=' || {query_value('r.uuid')} AS href,
                   s.created_at AS observed_at,s.id<>(SELECT max(id) FROM snapshot) AS historical
            FROM rule r JOIN snapshot s ON s.id=r.snapshot_id
            LEFT JOIN refs_by_rule refs ON refs.snapshot_id=r.snapshot_id AND refs.rule_uuid=r.uuid
            LEFT JOIN attack_markup m ON m.rule_uuid=r.uuid
        """,
    ),
    Source(
        key="siem.hygiene", area="siem", label="Находки при анализе правил SIEM", tables=("finding", "snapshot"),
        sql=f"""
            SELECT f.snapshot_id || '/' || f.object_uuid AS key,
                   coalesce(nullif(max(f.object_name),''),f.object_uuid) AS title,
                   ARRAY[f.object_uuid]::text[] || coalesce(
                       array_agg(DISTINCT f.value ORDER BY f.value) FILTER (
                           WHERE f.shape IN ('ip','cidr') AND pg_input_is_valid(f.value,'inet')
                              OR f.shape='fqdn' AND f.value ~ '^[A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)+[.]?$'
                       ),ARRAY[]::text[]) AS aliases,
                   concat_ws(' · ','Находок: ' || count(*),
                       string_agg(DISTINCT f.severity,' ' ORDER BY f.severity),
                       string_agg(DISTINCT f.field,' ' ORDER BY f.field)) AS body,
                   string_agg(DISTINCT f.table_name,' ' ORDER BY f.table_name) AS related,
                   '/siem/snapshots/' || s.id || '/hygiene?object_uuid=' || {query_value('f.object_uuid')} AS href,
                   s.created_at AS observed_at,s.id<>(SELECT max(id) FROM snapshot) AS historical
            FROM finding f JOIN snapshot s ON s.id=f.snapshot_id
            GROUP BY f.snapshot_id,f.object_uuid,s.id,s.created_at
        """,
    ),
    Source(
        key="siem.hunt", area="siem", label="Библиотека Threat Hunting", tables=("th_hunt", "th_query"),
        sql="""
            SELECT h.id::text AS key,coalesce(nullif(h.name,''),h.code) AS title,ARRAY[h.code]::text[] AS aliases,
                   h.description AS body,concat_ws(' ',h.technique_id,queries.names) AS related,
                   '/siem/hunting/library/' || h.id AS href,h.updated_at AS observed_at
            FROM th_hunt h LEFT JOIN (
                SELECT hunt_id,string_agg(concat_ws(' ',query_id,name,description),' ' ORDER BY position,id) AS names
                FROM th_query GROUP BY hunt_id
            ) queries ON queries.hunt_id=h.id WHERE h.deleted_at IS NULL
        """,
    ),
    Source(
        key="siem.hunt-finding", area="siem", label="Находки Threat Hunting", tables=("th_finding", "th_hunt"),
        sql="""
            SELECT f.id::text AS key,
                   concat_ws(' · ',coalesce(nullif(f.hunt_code,''),'Находка #' || f.id),f.query_id,
                             to_char(f.period_to AT TIME ZONE 'UTC','YYYY-MM-DD')) AS title,
                   ARRAY[f.hunt_code,f.query_id]::text[] AS aliases,
                   concat_ws(' · ',f.kind,'Событий: ' || f.event_count) AS body,
                   concat_ws(' ',h.name,h.technique_id) AS related,
                   '/siem/hunting/findings/' || f.id AS href,f.period_to AS observed_at,true AS historical
            FROM th_finding f LEFT JOIN th_hunt h ON h.id=f.hunt_id
        """,
    ),
    Source(
        key="siem.hunt-run", area="siem", label="Прогоны Threat Hunting", tables=("th_run", "th_run_query"),
        sql="""
            SELECT r.id::text AS key,'Ночной прогон · ' || to_char(r.target_date,'YYYY-MM-DD') AS title,
                   concat_ws(' · ',r.status,'Запросов: ' || r.queries_total,'Находок: ' || r.findings) AS body,
                   q.names AS related,'/siem/hunting/runs/' || r.id AS href,r.period_to AS observed_at,true AS historical
            FROM th_run r LEFT JOIN (
                SELECT run_id,string_agg(DISTINCT concat_ws(' ',hunt_code,query_id),' '
                                          ORDER BY concat_ws(' ',hunt_code,query_id)) AS names
                FROM th_run_query GROUP BY run_id
            ) q ON q.run_id=r.id
        """,
    ),
    Source(
        key="siem.deep-hunt", area="siem", label="Большие ханты", tables=("th_deep_hunt", "th_hunt"),
        sql="""
            SELECT d.id::text AS key,coalesce(nullif(d.title,''),'Большой хант #' || d.id) AS title,
                   concat_ws(' · ',d.status,'Событий: ' || d.events) AS body,
                   concat_ws(' ',h.code,h.name,h.technique_id,d.query_id) AS related,
                   '/siem/hunting/deep/' || d.id AS href,coalesce(d.finished_at,d.created_at) AS observed_at,
                   d.finished_at IS NOT NULL AS historical
            FROM th_deep_hunt d LEFT JOIN th_hunt h ON h.id=d.hunt_id
        """,
    ),
    Source(
        key="siem.hunt-material", area="siem", label="Материалы Threat Hunting", tables=("th_intel_item",),
        sql=f"""
            SELECT i.id::text AS key,coalesce(nullif(i.title,''),i.id) AS title,
                   concat_ws(' · ',i.source_id,i.kind,i.format,CASE WHEN i.kind='news' THEN left(i.text,6000) END) AS body,
                   (SELECT string_agg(t,' ' ORDER BY t) FROM jsonb_array_elements_text(i.technique_ids_json::jsonb) t) AS related,
                   '/siem/hunting/materials?id=' || {query_value('i.id')} AS href,
                   coalesce(i.published_at,i.collected_at) AS observed_at,true AS historical
            FROM th_intel_item i
        """,
    ),
    Source(
        key="siem.logon", area="siem", requires=("assets",), label="Входы пользователей SIEM",
        tables=("siem_logon", "asset_user", "asset"),
        sql=f"""
            WITH logons AS (
                SELECT l.*,coalesce(u.merged_into,u.id) AS linked_user,
                       coalesce(dst.merged_into,dst.id,src.merged_into,src.id) AS linked_host,
                       concat_ws(chr(92),nullif(l.domain,''),nullif(l."user",'')) AS account
                FROM siem_logon l
                LEFT JOIN asset_user u ON u.id=l.user_id
                LEFT JOIN asset dst ON dst.id=l.dst_asset_id LEFT JOIN asset src ON src.id=l.src_asset_id
            )
            SELECT id::text AS key,concat_ws(' → ',coalesce(nullif(account,''),'Вход SIEM'),
                       coalesce(nullif(dst_host,''),nullif(dst_ip,''))) AS title,
                   ARRAY[account,"user",domain,src_host,src_ip,dst_host,dst_ip]::text[] AS aliases,
                   table_name AS body,coalesce('user:' || linked_user,'host:' || linked_host) AS entity_id,
                   CASE WHEN linked_user IS NOT NULL THEN '/assets/users?user=' || linked_user
                        WHEN linked_host IS NOT NULL THEN '/assets/list?asset=' || linked_host
                        ELSE '/assets/users?q=' || {query_value('account')} END AS href,
                   last_login AS observed_at,true AS historical
            FROM logons
        """,
    ),
)
