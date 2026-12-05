"""Analyst-facing VM records and their searchable relationships."""
from .source_types import Source
from .sources_intel_links import query_value

SOURCES = (
    Source(
        key="vm.advisory", area="vm", label="Справочник CVE и GHSA",
        tables=("vm_ref_nvd", "vm_cve", "vm_ref_kev", "vm_ref_epss", "vm_ref_attack",
                "vm_ref_exploitdb_cve", "vm_ref_msf_cve", "vm_image_cve", "vm_ref_ghsa",
                "vm_ref_ghsa_alias", "vm_ref_ghsa_package", "vm_nvd_product",
                "vm_trend_ingest_state", "vm_trend_enrichment"),
        sql="""
            WITH enrichment AS (
                SELECT upper(substr(e.external_id, 5)) AS id, e.data
                FROM vm_trend_enrichment e
                JOIN vm_trend_ingest_state s ON s.id=1 AND s.active_generation=e.generation
                WHERE NOT e.retracted AND left(e.external_id, 4)='cve:'
            ), identifiers AS (
                SELECT upper(cve_id) AS id FROM vm_ref_nvd
                UNION SELECT upper(cve_id) FROM vm_cve
                UNION SELECT upper(cve_id) FROM vm_ref_kev
                UNION SELECT upper(cve_id) FROM vm_ref_epss
                UNION SELECT upper(cve_id) FROM vm_ref_attack
                UNION SELECT upper(cve_id) FROM vm_ref_exploitdb_cve
                UNION SELECT upper(cve_id) FROM vm_ref_msf_cve
                UNION SELECT DISTINCT upper(cve_id) FROM vm_image_cve
                UNION SELECT upper(ghsa_id) FROM vm_ref_ghsa
                UNION SELECT upper(alias) FROM vm_ref_ghsa_alias
                UNION SELECT id FROM enrichment
            ), aliases AS (
                SELECT id, array_agg(DISTINCT alias ORDER BY alias) AS ids
                FROM (
                    SELECT upper(ghsa_id) AS id, alias FROM vm_ref_ghsa_alias
                    UNION ALL SELECT upper(alias), ghsa_id FROM vm_ref_ghsa_alias
                ) pairs GROUP BY id
            ), products AS (
                SELECT cve_id, string_agg(concat_ws(' ',vendor,product),' ' ORDER BY vendor,product) AS names
                FROM vm_nvd_product GROUP BY cve_id
            ), packages AS (
                SELECT ghsa_id, string_agg(concat_ws(' ',ecosystem,name,purl),' ' ORDER BY position) AS names
                FROM vm_ref_ghsa_package GROUP BY ghsa_id
            ), techniques AS (
                SELECT cve_id, string_agg(technique_id,' ' ORDER BY technique_id) AS ids
                FROM vm_ref_attack GROUP BY cve_id
            )
            SELECT i.id AS key, coalesce(g.ghsa_id,i.id) AS title, a.ids AS aliases,
                   concat_ws(' · ',nullif(k.name,''),nullif(g.summary,''),
                       nullif(n.description,''),nullif(c.description,''),
                       nullif(e.data->>'description',''),g.severity,
                       CASE WHEN k.cve_id IS NOT NULL THEN 'CISA KEV' END) AS body,
                   concat_ws(' ',k.vendor,k.product,p.names,pkg.names,t.ids,
                       CASE WHEN jsonb_typeof(e.data->'affected_products')='array' THEN
                           (SELECT string_agg(v,' ' ORDER BY v)
                            FROM jsonb_array_elements_text(e.data->'affected_products') v) END) AS related,
                   '/vm/cve?id=' || coalesce(g.ghsa_id,i.id) AS href,
                   coalesce(g.published,n.published::timestamp AT TIME ZONE 'UTC',
                            c.published::timestamp AT TIME ZONE 'UTC') AS observed_at
            FROM identifiers i
            LEFT JOIN vm_ref_nvd n ON n.cve_id=i.id
            LEFT JOIN vm_cve c ON c.cve_id=i.id
            LEFT JOIN vm_ref_kev k ON k.cve_id=i.id
            LEFT JOIN vm_ref_ghsa g ON g.ghsa_id='GHSA-' || lower(substr(i.id,6)) AND left(i.id,5)='GHSA-'
            LEFT JOIN aliases a ON a.id=i.id
            LEFT JOIN products p ON p.cve_id=i.id
            LEFT JOIN packages pkg ON pkg.ghsa_id=g.ghsa_id
            LEFT JOIN techniques t ON t.cve_id=i.id
            LEFT JOIN enrichment e ON e.id=i.id
            WHERE i.id ~ '^(CVE-[0-9]{4}-[0-9]{4,19}|GHSA(-[23456789CFGHJMPQRVWX]{4}){3})$'
        """,
    ),
    Source(
        key="vm.product", area="vm", label="Продукты и пакеты в бюллетенях",
        tables=("vm_nvd_product", "vm_ref_ghsa_package"),
        sql="""
            WITH mentions AS (
                SELECT 'NVD' AS catalog, vendor, product AS name, cve_id AS advisory FROM vm_nvd_product
                UNION ALL
                SELECT 'GHSA', ecosystem, name, ghsa_id FROM vm_ref_ghsa_package
            )
            SELECT md5(jsonb_build_array(catalog,vendor,name)::text) AS key,
                   concat_ws(' / ',nullif(vendor,''),name) AS title, ARRAY[name] AS aliases,
                   concat_ws(' · ',catalog,'Бюллетеней: ' || count(DISTINCT advisory),
                             'Карточка: ' || min(advisory)) AS body,
                   '/vm/cve?id=' || min(advisory) AS href
            FROM mentions WHERE nullif(btrim(name),'') IS NOT NULL
            GROUP BY catalog,vendor,name
        """,
    ),
    Source(
        key="vm.host", area="vm", label="Хосты и уязвимости VM",
        tables=("vm_host", "vm_host_cve", "vm_import"),
        sql="""
            SELECT h.id::text AS key, coalesce(nullif(h.hostname,''),nullif(h.ip,''),'Хост VM #' || h.id) AS title,
                   ARRAY[h.hostname,split_part(h.hostname,'.',1),h.ip]::text[] AS aliases,
                   concat_ws(' · ',h.os_name,h.criticality,h.zone) AS body,
                   concat_ws(' ',h.groups,cv.ids) AS related,
                   '/vm/vulns?status=all&host_id=' || h.id AS href,
                   (SELECT max(finished_at) FROM vm_import) AS observed_at
            FROM vm_host h LEFT JOIN (
                SELECT host_id,string_agg(cve_id,' ' ORDER BY cve_id) AS ids FROM vm_host_cve GROUP BY host_id
            ) cv ON cv.host_id=h.id
        """,
    ),
    Source(
        key="vm.harbor-image", area="vm", label="Образы Harbor",
        tables=("vm_image", "vm_image_cve"),
        sql="""
            SELECT i.id::text AS key, concat_ws('/',nullif(i.project,''),i.repository) AS title,
                   ARRAY[i.digest,split_part(i.digest,':',2),i.project,i.repository]::text[]
                       || ARRAY(SELECT tags.value FROM jsonb_array_elements_text(i.tags::jsonb) AS tags(value))
                       || ARRAY(SELECT ids.value FROM jsonb_array_elements_text(i.runtime_ids::jsonb) AS ids(value)) AS aliases,
                   concat_ws(' · ',i.platform,i.artifact_kind,i.scanner,i.scan_status) AS body,
                   concat_ws(' ',f.advisories,f.packages) AS related,
                   '/vm/images/' || i.id AS href, i.synced_at AS observed_at
            FROM vm_image i LEFT JOIN (
                SELECT image_id,string_agg(DISTINCT cve_id,' ' ORDER BY cve_id) AS advisories,
                       string_agg(DISTINCT concat_ws(' ',package,installed_version,fixed_version),' '
                                  ORDER BY concat_ws(' ',package,installed_version,fixed_version)) AS packages
                FROM vm_image_cve GROUP BY image_id
            ) f ON f.image_id=i.id
        """,
    ),
    Source(
        key="vm.installed-package", area="vm", requires=("assets",), label="Установленные пакеты MaxPatrol VM",
        tables=("vm_package_host", "asset_observation", "asset"),
        sql="""
            WITH installations AS (
                SELECT h.kind,h.hostname,h.ip,h.changed_at,p.name,p.version,p.publisher,p.arch,o.asset_id
                FROM vm_package_host h
                JOIN asset_observation o ON o.source='vm' AND o.source_key=h.source_key AND o.gone_at IS NULL
                JOIN asset a ON a.id=o.asset_id AND a.merged_into IS NULL
                CROSS JOIN LATERAL jsonb_to_recordset(h.packages) AS p(name text,version text,publisher text,arch text)
                WHERE nullif(btrim(p.name),'') IS NOT NULL
            )
            SELECT md5(jsonb_build_array(kind,publisher,name,version,arch)::text) AS key,
                   concat_ws(' ',name,nullif(version,'')) AS title, ARRAY[name,publisher] AS aliases,
                   concat_ws(' · ',publisher,arch,'Хостов: ' || count(DISTINCT asset_id)) AS body,
                   string_agg(DISTINCT concat_ws(' ',hostname,ip),' ' ORDER BY concat_ws(' ',hostname,ip)) AS related,
                   '/assets/list?asset=' || min(asset_id) AS href, max(changed_at) AS observed_at
            FROM installations GROUP BY kind,publisher,name,version,arch
        """,
    ),
    Source(
        key="vm.sbom", area="vm", requires=("assets",), label="Проверки SBOM и Trivy",
        tables=("vm_host_sbom_scan", "vm_sbom_confirmed_cve", "asset"),
        sql="""
            SELECT s.asset_id::text AS key, 'SBOM · ' || coalesce(nullif(a.fqdn,''),nullif(a.name,''),
                       nullif(a.ip,''),'Хост #' || a.id) AS title,
                   ARRAY[s.digest,a.fqdn,a.name,a.ip]::text[] AS aliases,
                   concat_ws(' · ',s.status,s.target,s.scanner_version,s.db_version) AS body,
                   findings.ids AS related, 'host:' || a.id AS entity_id,
                   '/vm/vulns?status=all&asset_id=' || a.id AS href,
                   coalesce(s.scan_at,s.started_at,s.requested_at) AS observed_at
            FROM vm_host_sbom_scan s JOIN asset a ON a.id=s.asset_id AND a.merged_into IS NULL
            LEFT JOIN (
                SELECT asset_id,string_agg(cve_id,' ' ORDER BY cve_id) AS ids
                FROM vm_sbom_confirmed_cve GROUP BY asset_id
            ) findings ON findings.asset_id=s.asset_id
        """,
    ),
    Source(
        key="vm.publication", area="vm", label="Публикации и исследования угроз",
        tables=("vm_trend_publication", "vm_trend_evidence", "vm_trend_card", "vm_trend_ingest_state", "vm_trend_source"),
        sql=f"""
            WITH links AS (
                SELECT e.publication_id,min(c.id) AS first_card,
                       string_agg(c.id,' ' ORDER BY c.id) AS cards
                FROM vm_trend_evidence e JOIN vm_trend_card c ON c.id=e.card_id
                GROUP BY e.publication_id
            )
            SELECT p.external_id::text AS key,coalesce(nullif(p.data->>'title',''),l.first_card) AS title,
                   ARRAY[p.external_id]::text[] AS aliases,
                   concat_ws(' · ',nullif(s.data->>'name',''),p.source_id,p.data->>'publisher_id',
                             left(p.data->>'text',6000),p.analysis->>'summary_ru') AS body,
                   l.cards AS related, '/vm/trends?period=all&id=' || {query_value('l.first_card')} AS href,
                   coalesce(CASE WHEN (p.data->>'published_at') ~ '^[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}'
                                      AND pg_input_is_valid(p.data->>'published_at','timestamptz') THEN
                                CASE WHEN p.data->>'published_at' ~ '(Z|[+-][0-9]{{2}}:[0-9]{{2}})$'
                                     THEN (p.data->>'published_at')::timestamptz
                                     ELSE (p.data->>'published_at')::timestamp AT TIME ZONE 'UTC' END END,
                            p.received_at) AS observed_at, true AS historical
            FROM vm_trend_publication p
            JOIN vm_trend_ingest_state active ON active.id=1 AND active.active_generation=p.generation
            JOIN links l ON l.publication_id=p.id
            LEFT JOIN vm_trend_source s ON s.generation=p.generation AND s.external_id=p.source_id
            WHERE NOT p.retracted
        """,
    ),
)
