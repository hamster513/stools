from api.platform.search.sources_intel import SOURCES


def _isolated(cur, *keys):
    selected = {s.key: s.sql for s in SOURCES if s.key in keys}
    tables = {t for s in SOURCES if s.key in keys for t in s.tables}
    for table in sorted(tables):
        cur.execute(f'CREATE TEMP TABLE "{table}" ON COMMIT DROP AS SELECT * FROM public."{table}" WITH NO DATA')
    return selected


def _rows(cur, sql):
    cur.execute(f"SELECT row_to_json(r) FROM ({sql}) r ORDER BY r.key LIMIT 30")
    return [item[0] for item in cur.fetchall()]


def test_active_bundle_uses_translations_and_tactic_ids(migrated_database):
    with migrated_database.begin() as conn, conn.connection.driver_connection.cursor() as cur:
        sql = _isolated(cur, "attack.technique", "attack.tactic")
        cur.execute("""INSERT INTO attack_bundle(id,techniques_json,tactics_json) VALUES
            (1,'[{"technique_id":"T1000","name":"Fixture","tactics":["execution"]}]',
                '[{"shortname":"execution","name":"Execution"}]')""")
        cur.execute("""INSERT INTO attack_translation(technique_id,name_ru) VALUES ('T1000','Пример')""")
        cur.execute("""INSERT INTO attack_ru_ttp(technique_id,actors_json,malware_json,tools_json,command_line)
            VALUES ('T1000','["Fixture group"]','[]','[]','private command')""")
        technique, = _rows(cur, sql["attack.technique"])
        tactic, = _rows(cur, sql["attack.tactic"])
        assert "Пример" in technique["aliases"]
        assert {"TA0002", "Fixture", "group"} <= set(technique["related"].split())
        assert "private command" not in str(technique)
        assert "TA0002" in tactic["aliases"] and tactic["related"] == "T1000"
        assert technique["href"] == "/attack/matrix?technique=T1000"


def test_publications_only_use_active_evidence_and_public_fields(migrated_database):
    with migrated_database.begin() as conn, conn.connection.driver_connection.cursor() as cur:
        sql = _isolated(cur, "vm.publication")
        cur.execute("INSERT INTO vm_trend_ingest_state(id,active_generation) VALUES (1,'live')")
        cur.execute("INSERT INTO vm_trend_card(id) VALUES ('CVE-2026-1234'),('CVE-2026-5678')")
        cur.execute("""INSERT INTO vm_trend_publication(id,external_id,generation,retracted,data) VALUES
            (1,'active','live',false,'{"title":"Публикация","published_at":"2026-12-03T19:00:00+03:00","internal":"hidden"}'),
            (2,'staged','next',false,'{"title":"Новая загрузка"}'),
            (3,'retracted','live',true,'{"title":"Отозвано"}')""")
        cur.execute("""INSERT INTO vm_trend_evidence(publication_id,card_id) VALUES
            (1,'CVE-2026-1234'),(1,'CVE-2026-5678'),(2,'CVE-2026-1234'),(3,'CVE-2026-1234')""")
        entry, = _rows(cur, sql["vm.publication"])
        assert entry["key"] == "active" and entry["title"] == "Публикация"
        assert entry["related"].split() == ["CVE-2026-1234", "CVE-2026-5678"]
        assert entry["href"] == "/vm/trends?period=all&id=CVE-2026-1234"
        assert "hidden" not in str(entry)


def test_rule_metadata_and_network_values_exclude_raw_contents(migrated_database):
    with migrated_database.begin() as conn, conn.connection.driver_connection.cursor() as cur:
        sql = _isolated(cur, "siem.rule", "siem.hygiene")
        cur.execute("INSERT INTO snapshot(id) VALUES (10),(11)")
        cur.execute("""INSERT INTO rule(id,snapshot_id,uuid,name,body_text,description_ru)
            VALUES (1,10,'rule /&','Правило','hidden raw code','Открытое описание')""")
        cur.execute("""INSERT INTO finding(snapshot_id,object_uuid,object_name,shape,value,body_excerpt)
            VALUES (10,'rule /&','Правило','ip','192.0.2.12','private log'),
                   (10,'rule /&','Правило',NULL,'private constant','private log')""")
        rule, = _rows(cur, sql["siem.rule"])
        finding, = _rows(cur, sql["siem.hygiene"])
        assert rule["historical"] and rule["body"] == "Открытое описание"
        assert "hidden" not in str(rule) and "private" not in str(finding)
        assert rule["href"].endswith("uuid=%72%75%6c%65%20%2f%26")
        assert "192.0.2.12" in finding["aliases"]


def test_cve_advisory_aliases_orphan_references_and_products(migrated_database):
    with migrated_database.begin() as conn, conn.connection.driver_connection.cursor() as cur:
        sql = _isolated(cur, "vm.advisory", "vm.product", "vm.harbor-image")
        cur.execute("INSERT INTO vm_ref_nvd(cve_id,description) VALUES ('CVE-2026-1000','Проверка NVD')")
        cur.execute("INSERT INTO vm_nvd_product(cve_id,vendor,product) VALUES ('CVE-2026-1000','Acme','Widget')")
        cur.execute("INSERT INTO vm_ref_epss(cve_id) VALUES ('CVE-2026-1001')")
        cur.execute("INSERT INTO vm_ref_ghsa(ghsa_id,summary) VALUES ('GHSA-2345-6789-cfgh','Проверка GHSA')")
        cur.execute("INSERT INTO vm_ref_ghsa_alias(ghsa_id,alias) VALUES ('GHSA-2345-6789-cfgh','CVE-2026-1000')")
        cur.execute("""INSERT INTO vm_image(id,project,repository,digest,tags,runtime_ids)
            VALUES (4,'example','web','sha256:1234','["stable"]','["sha256:5678"]')""")
        cur.execute("""INSERT INTO vm_image_cve(image_id,cve_id,package,installed_version)
            VALUES (4,'CVE-2026-1000','Widget','3.0')""")
        advisories = {row["key"]: row for row in _rows(cur, sql["vm.advisory"])}
        assert set(advisories) == {"CVE-2026-1000", "CVE-2026-1001", "GHSA-2345-6789-CFGH"}
        assert "GHSA-2345-6789-cfgh" in advisories["CVE-2026-1000"]["aliases"]
        assert "Acme Widget" in advisories["CVE-2026-1000"]["related"]
        assert advisories["GHSA-2345-6789-CFGH"]["href"] == "/vm/cve?id=GHSA-2345-6789-cfgh"
        product, = _rows(cur, sql["vm.product"])
        assert product["href"] == "/vm/cve?id=CVE-2026-1000"
        image, = _rows(cur, sql["vm.harbor-image"])
        assert "stable" in image["aliases"] and "sha256:5678" in image["aliases"]
        assert "Widget 3.0" in image["related"]
