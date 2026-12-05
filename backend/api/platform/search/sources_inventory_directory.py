"""Search projections for AD and Kaspersky Security Center."""

from .source_types import Source
from .sources_inventory_files import ARCHIVE_SOURCES


def _snapshot_rows(area, label, key, table, identity, select_fields, extra_tables=(), joins=""):
    # Keep the latest evidence for each distinct identity within its own domain or server.
    scope = "domain_id" if area == "ad" else "server_id"
    snap = f"{area}_snapshot"
    return Source(
        key=key,
        area=area,
        label=label,
        tables=(table, snap, *extra_tables),
        sql=f"""
        WITH snapshots AS (
            SELECT id, {scope} AS scope, collected_at,
                   row_number() OVER (PARTITION BY {scope} ORDER BY collected_at DESC,id DESC) AS pos
            FROM {snap}
        ), evidence AS (
            SELECT DISTINCT ON (s.scope,{identity}) r.id AS row_id,s.id AS snapshot_id,s.scope,s.collected_at,s.pos
            FROM {table} r JOIN snapshots s ON s.id=r.snapshot_id
            ORDER BY s.scope,{identity},s.collected_at DESC,s.id DESC,r.id DESC
        )
        SELECT r.id::text AS key,s.collected_at AS observed_at,s.pos>1 AS historical, {select_fields}
        FROM evidence s JOIN {table} r ON r.id=s.row_id {joins}
    """,
    )


def _snapshots(area, label):
    if area == "ad":
        scope, parent, name, prefix = "domain_id", "ad_domain", "dns_root", "/ad/domains/"
    else:
        scope, parent, name, prefix = "server_id", "ksc_server", "name", "/ksc/servers/"
    table = f"{area}_snapshot"
    return Source(
        key=f"{area}-snapshots",
        area=area,
        label=label,
        tables=(table, parent),
        sql=f"""
        SELECT s.id::text AS key,concat_ws(' · ',nullif(p.{name},''),'Снимок #'||s.id) AS title,
               ARRAY[s.sha256,s.filename]::text[] AS aliases,concat_ws(' ',s.source,s.collector,s.analyzer_version) AS body,
               p.{name}::text AS related,'{prefix}'||s.{scope}||'/snapshots' AS href,s.collected_at AS observed_at,
               row_number() OVER (PARTITION BY s.{scope} ORDER BY s.collected_at DESC,s.id DESC)>1 AS historical
        FROM {table} s JOIN {parent} p ON p.id=s.{scope}
    """,
    )


def _policy_href(tab=""):
    suffix = f"'?tab={tab}'" if tab else "''"
    return f"""CASE WHEN s.pos>1 THEN '/ksc/servers/'||s.scope||'/snapshots'
                 ELSE '/ksc/servers/'||s.scope||'/policies/'||r.policy_id||{suffix} END AS href"""


_POLICY_JOIN = """LEFT JOIN LATERAL (
    SELECT p.name FROM ksc_policy p WHERE p.snapshot_id=s.snapshot_id AND p.policy_id=r.policy_id
    ORDER BY p.id LIMIT 1
) p ON TRUE"""


DIRECTORY_SOURCES = (
    Source(
        key="ad-domain",
        area="ad",
        label="Домены Active Directory",
        tables=("ad_domain",),
        sql="""
        SELECT id::text AS key,coalesce(nullif(dns_root,''),nullif(netbios,''),sid)::text AS title,
               ARRAY[dns_root,netbios,sid,dn]::text[] AS aliases,'Active Directory'::text AS body,
               '/ad/domains/'||id AS href,created_at AS observed_at FROM ad_domain
    """,
    ),
    _snapshots("ad", "Снимки AD"),
    _snapshot_rows(
        "ad",
        "Находки AD",
        "ad-findings",
        "ad_finding",
        "r.key",
        """
        concat_ws(' · ',r."check",nullif(r.identity,''),nullif(r.target,'')) AS title,
        ARRAY[r.key,r.identity_sid,r.identity,r.target,r."check"]::text[] AS aliases,
        concat_ws(' ',r."right",r.severity,CASE WHEN r.allowlisted THEN 'исключение' END) AS body,
        '/ad/domains/'||s.scope||'/findings?snapshot='||s.snapshot_id||'&key='||r.key AS href
    """,
    ),
    Source(
        key="ksc-servers",
        area="ksc",
        label="Серверы KSC",
        tables=("ksc_server",),
        sql="""
        SELECT id::text AS key,coalesce(nullif(name,''),'KSC #'||id) AS title,ARRAY[name]::text[] AS aliases,
               concat_ws(' ','Kaspersky Security Center',version) AS body,'/ksc/servers/'||id AS href,
               created_at AS observed_at FROM ksc_server
    """,
    ),
    _snapshots("ksc", "Снимки KSC"),
    _snapshot_rows(
        "ksc",
        "Устройства и защита KSC",
        "ksc-hosts",
        "ksc_host",
        "r.host_id,r.name,r.fqdn,r.ip,r.product,r.product_version,r.agent_version",
        r"""
        coalesce(nullif(r.fqdn,''),nullif(r.name,''),nullif(r.ip,''),r.host_id) AS title,
        ARRAY[r.name,r.fqdn,r.ip,r.host_id]::text[] AS aliases,
        concat_ws(' ',r.os,r.domain,r.product,r.product_version,r.agent_version,r.protection,r.status) AS body,
        r.group_path::text AS related,CASE WHEN s.pos>1 THEN '/ksc/servers/'||s.scope||'/snapshots'
             ELSE '/ksc/servers/'||s.scope||'/hosts?host='||
                  regexp_replace(encode(convert_to(r.host_id,'UTF8'),'hex'),'(..)','%\1','g') END AS href
    """,
    ),
    _snapshot_rows(
        "ksc",
        "Находки антивирусной защиты",
        "ksc-findings",
        "ksc_finding",
        "r.key",
        """
        concat_ws(' · ',r."check",nullif(r.host,''),CASE WHEN r."check"<>'LICENSE' THEN nullif(r.target,'') END) AS title,
        ARRAY[r.key,r."check",r.host,r.host_key,CASE WHEN r."check"<>'LICENSE' THEN r.target END]::text[] AS aliases,
        concat_ws(' ',r.severity,CASE WHEN r.allowlisted THEN 'исключение' END) AS body,
        '/ksc/servers/'||s.scope||'/findings?snapshot='||s.snapshot_id||'&key='||r.key AS href
    """,
    ),
    _snapshot_rows(
        "ksc",
        "Политики KSC",
        "ksc-policies",
        "ksc_policy",
        "r.policy_id,r.name,r.product,r.version",
        f"""
        coalesce(nullif(r.name,''),'Политика #'||r.policy_id) AS title,
        ARRAY[r.name,r.policy_id::text]::text[] AS aliases,
        concat_ws(' ',r.product,r.version,CASE WHEN r.active THEN 'активна' END) AS body,r.group_path::text AS related,
        {_policy_href()}
    """,
    ),
    _snapshot_rows(
        "ksc",
        "Профили политик KSC",
        "ksc-profiles",
        "ksc_profile",
        "r.policy_id,r.name",
        f"""
        coalesce(nullif(r.name,''),'Профиль политики #'||r.policy_id) AS title,
        concat_ws(' ',CASE WHEN r.enabled THEN 'включён' ELSE 'выключен' END,'приоритет',r.priority) AS body,
        p.name::text AS related,{_policy_href("profiles")}
    """,
        ("ksc_policy",),
        _POLICY_JOIN,
    ),
    _snapshot_rows(
        "ksc",
        "Исключения KSC",
        "ksc-exclusions",
        "ksc_exclusion",
        "r.policy_id,r.profile,r.key",
        f"""
        coalesce(nullif(r.value,''),nullif(r.kind,''),'Исключение')::text AS title,
        ARRAY[r.key,r.value]::text[] AS aliases,
        concat_ws(' ',r.kind,CASE WHEN r.enabled THEN 'включено' ELSE 'выключено' END) AS body,
        concat_ws(' ',p.name,r.profile) AS related,{_policy_href("exclusions")}
    """,
        ("ksc_policy",),
        _POLICY_JOIN,
    ),
    _snapshot_rows(
        "ksc",
        "Правила сетевого экрана KSC",
        "ksc-netrules",
        "ksc_net_rule",
        "r.policy_id,r.profile,r.key,r.name",
        f"""
        coalesce(nullif(r.name,''),'Правило #'||r.position) AS title,
        ARRAY[r.key,r.name,r.local_ports,r.remote_ports]::text[] || ARRAY(
            SELECT DISTINCT value FROM regexp_split_to_table(r.addresses,'[^[:alnum:].:/_%-]+') v(value)
            WHERE (value LIKE '%.%' OR value LIKE '%:%') AND pg_input_is_valid(value,'inet')) AS aliases,
        concat_ws(' ',r.layer,r.protocol,r.direction,r.action,r.addresses,r.local_ports,r.remote_ports,
                  CASE WHEN r.enabled THEN 'включено' ELSE 'выключено' END) AS body,
        concat_ws(' ',p.name,r.profile) AS related,{_policy_href("netrules")}
    """,
        ("ksc_policy",),
        _POLICY_JOIN,
    ),
    _snapshot_rows(
        "ksc",
        "Сетевой экран и HIPS",
        "ksc-firewall",
        "ksc_policy_firewall",
        "r.policy_id,r.profile,r.enabled,r.hips_enabled,md5(r.zones_json),md5(r.app_groups_json)",
        f"""
        concat_ws(' · ','Firewall / HIPS',coalesce(nullif(p.name,''),'Политика #'||r.policy_id),nullif(r.profile,'')) AS title,
        ARRAY(SELECT DISTINCT identifier
              FROM jsonb_array_elements(r.zones_json::jsonb) z CROSS JOIN LATERAL (VALUES
                (z->>'name'),(z#>>'{{address,host}}'),(z#>>'{{address,ip}}'),
                (CASE WHEN nullif(z#>>'{{address,ip}}','') IS NOT NULL AND z#>>'{{address,mask}}' IS NOT NULL
                      THEN concat(z#>>'{{address,ip}}','/',z#>>'{{address,mask}}') END)
              ) t(identifier) WHERE nullif(identifier,'') IS NOT NULL) AS aliases,
        concat_ws(' ',CASE WHEN r.enabled THEN 'сетевой экран включён' WHEN NOT r.enabled THEN 'сетевой экран выключен' END,
            CASE WHEN r.hips_enabled THEN 'HIPS включён' WHEN NOT r.hips_enabled THEN 'HIPS выключен' END,
            (SELECT string_agg(v->>'name',' ') FROM jsonb_array_elements(r.app_groups_json::jsonb) v)) AS body,
        concat_ws(' ',r.profile,p.name) AS related,{_policy_href("netrules")}
        """,
        ("ksc_policy",),
        _POLICY_JOIN,
    ),
    Source(
        key="ksc-groups",
        area="ksc",
        label="Группы администрирования KSC",
        tables=("ksc_host", "ksc_policy_scope", "ksc_snapshot"),
        sql=r"""
        WITH snapshots AS (
            SELECT id,server_id,collected_at,row_number() OVER (
                PARTITION BY server_id ORDER BY collected_at DESC,id DESC) AS pos FROM ksc_snapshot
        ), paths AS (
            SELECT snapshot_id,group_id,group_path FROM ksc_host WHERE group_id>=0
            UNION SELECT snapshot_id,group_id,group_path FROM ksc_policy_scope WHERE group_id>=0
        ), evidence AS (
            SELECT DISTINCT ON (s.server_id,p.group_id,p.group_path) s.server_id,s.collected_at,s.pos,p.group_id,p.group_path
            FROM paths p JOIN snapshots s ON s.id=p.snapshot_id
            ORDER BY s.server_id,p.group_id,p.group_path,s.collected_at DESC,s.id DESC
        )
        SELECT concat(server_id,':',group_id,':',md5(group_path)) AS key,
               coalesce(nullif(group_path,''),'Группа #'||group_id) AS title,
               ARRAY[group_path,regexp_replace(group_path,'^.*[\\/]',''),group_id::text]::text[] AS aliases,
               CASE WHEN pos=1 THEN concat('kscgroup:',server_id,':',group_id) END AS entity_id,
               '/ksc/servers/'||server_id||CASE WHEN pos=1 THEN '/hosts' ELSE '/snapshots' END AS href,
               collected_at AS observed_at,pos>1 AS historical FROM evidence
    """,
    ),
    _snapshot_rows(
        "ksc",
        "Назначения политик KSC",
        "ksc-policy-scope",
        "ksc_policy_scope",
        "r.policy_id,r.group_id,r.group_path",
        f"""
        concat_ws(' — ',coalesce(nullif(p.name,''),'Политика #'||r.policy_id),
                  coalesce(nullif(r.group_path,''),'Группа #'||r.group_id)) AS title,
        CASE WHEN r.own THEN 'собственная политика' ELSE 'унаследованная политика' END AS body,
        concat_ws(' ',r.group_path,p.name) AS related,{_policy_href("scope")}
    """,
        ("ksc_policy",),
        _POLICY_JOIN,
    ),
    Source(
        key="ksc-changes",
        area="ksc",
        label="Изменения политик KSC",
        tables=("ksc_change", "ksc_snapshot"),
        sql="""
        SELECT c.id::text AS key,concat_ws(' · ',c.action,c.kind,nullif(c.policy_name,''),nullif(c.section,'')) AS title,
               concat_ws(' ',c.path,c.action,c.kind,c.section) AS body,concat_ws(' ',c.profile,c.policy_name) AS related,
               '/ksc/servers/'||s.server_id||'/changes' AS href,s.collected_at AS observed_at,true AS historical
        FROM ksc_change c JOIN ksc_snapshot s ON s.id=c.snapshot_id
    """,
    ),
    *ARCHIVE_SOURCES,
)
