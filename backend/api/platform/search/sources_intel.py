"""Search the active ATT&CK catalog and safe VM, SIEM and ToolBox records."""
from .source_types import Source
from .sources_intel_links import query_value
from .sources_intel_siem import SOURCES as SIEM
from .sources_intel_vm import SOURCES as VM

# The compact bundle stores tactic shortnames. Keep the UI translations and MITRE IDs as aliases.
# https://attack.mitre.org/tactics/enterprise/
_TACTICS = """(VALUES
    ('reconnaissance','TA0043','Разведка'), ('resource-development','TA0042','Разработка ресурсов'),
    ('initial-access','TA0001','Первичный доступ'), ('execution','TA0002','Выполнение'),
    ('persistence','TA0003','Закрепление'), ('privilege-escalation','TA0004','Повышение привилегий'),
    ('defense-evasion','TA0005','Обход защиты'), ('stealth','TA0005','Скрытность'),
    ('defense-impairment','TA0112','Подавление защиты'), ('credential-access','TA0006','Доступ к учётным данным'),
    ('discovery','TA0007','Разведка в системе'), ('lateral-movement','TA0008','Горизонтальное перемещение'),
    ('collection','TA0009','Сбор данных'), ('command-and-control','TA0011','Управление и контроль'),
    ('exfiltration','TA0010','Эксфильтрация'), ('impact','TA0040','Воздействие')
)"""

SOURCES = (
    *VM,
    Source(
        key="attack.technique", area="attack", label="Техники и подтехники ATT&CK",
        tables=("attack_bundle", "attack_translation", "attack_ru_ttp"),
        sql=f"""
            WITH techniques AS (
                SELECT DISTINCT ON (t.technique_id) t.*,b.loaded_at
                FROM attack_bundle b
                CROSS JOIN LATERAL jsonb_array_elements(b.techniques_json::jsonb) WITH ORDINALITY AS item(data,pos)
                CROSS JOIN LATERAL jsonb_to_record(item.data) AS t(
                    technique_id text,name text,description text,parent_id text,tactics text[])
                WHERE b.id=1 AND nullif(btrim(t.technique_id),'') IS NOT NULL
                ORDER BY t.technique_id,item.pos DESC
            ), actors_tools AS (
                SELECT r.technique_id,string_agg(DISTINCT n,' ' ORDER BY n) AS names
                FROM attack_ru_ttp r CROSS JOIN LATERAL jsonb_array_elements_text(
                    r.actors_json::jsonb || r.malware_json::jsonb || r.tools_json::jsonb) n
                GROUP BY r.technique_id
            )
            SELECT t.technique_id AS key,concat_ws(' · ',t.technique_id,coalesce(nullif(tr.name_ru,''),t.name)) AS title,
                   ARRAY[t.technique_id,t.name,tr.name_ru]::text[] AS aliases,
                   concat_ws(' ',tr.description_ru,t.description) AS body,
                   concat_ws(' ',t.parent_id,at.names,
                       (SELECT string_agg(concat_ws(' ',slug,meta.id,meta.ru),' ' ORDER BY slug)
                        FROM unnest(t.tactics) slug LEFT JOIN {_TACTICS} meta(shortname,id,ru)
                          ON meta.shortname=slug)) AS related,
                   '/attack/matrix?technique=' || {query_value('t.technique_id')} AS href,
                   greatest(t.loaded_at,tr.updated_at) AS observed_at
            FROM techniques t LEFT JOIN attack_translation tr ON tr.technique_id=t.technique_id
            LEFT JOIN actors_tools at ON at.technique_id=t.technique_id
        """,
    ),
    Source(
        key="attack.tactic", area="attack", label="Тактики ATT&CK", tables=("attack_bundle",),
        sql=f"""
            WITH tactics AS (
                SELECT DISTINCT ON (t.shortname) t.shortname,t.name,b.loaded_at
                FROM attack_bundle b
                CROSS JOIN LATERAL jsonb_array_elements(b.tactics_json::jsonb) WITH ORDINALITY AS item(data,pos)
                CROSS JOIN LATERAL jsonb_to_record(item.data) AS t(shortname text,name text)
                WHERE b.id=1 AND nullif(btrim(t.shortname),'') IS NOT NULL ORDER BY t.shortname,item.pos DESC
            ), techniques AS (
                SELECT slug,string_agg(t.technique_id,' ' ORDER BY t.technique_id) AS ids
                FROM attack_bundle b
                CROSS JOIN LATERAL jsonb_to_recordset(b.techniques_json::jsonb) AS t(technique_id text,tactics text[])
                CROSS JOIN LATERAL unnest(t.tactics) slug WHERE b.id=1 GROUP BY slug
            )
            SELECT t.shortname AS key,concat_ws(' · ',meta.id,coalesce(meta.ru,nullif(t.name,''),t.shortname)) AS title,
                   ARRAY[t.shortname,t.name,meta.ru,meta.id] AS aliases,p.ids AS related,
                   '/attack/matrix?tactic=' || {query_value('t.shortname')} AS href,t.loaded_at AS observed_at
            FROM tactics t LEFT JOIN {_TACTICS} meta(shortname,id,ru) ON meta.shortname=t.shortname
            LEFT JOIN techniques p ON p.slug=t.shortname
        """,
    ),
    *SIEM,
    Source(
        key="toolbox.scrub-job", area="toolbox", label="Задания обезличивания ToolBox", tables=("toolbox_job",),
        sql="""
            SELECT id::text AS key,'Обезличивание #' || id AS title,ARRAY[input_name,result_name]::text[] AS aliases,
                   concat_ws(' · ',input_kind,kind,status) AS body,'/toolbox/scrub/' || id AS href,
                   coalesce(finished_at,started_at) AS observed_at,finished_at IS NOT NULL AS historical
            FROM toolbox_job
        """,
    ),
)
