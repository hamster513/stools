from datetime import date
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from api.platform.search import index_query as search
from api.platform.search import index_worker as worker
from api.platform.search.source_types import FileGap, Source


@pytest.fixture
def isolated(migrated_database, monkeypatch, tmp_path):
    factory = sessionmaker(migrated_database)
    with factory.begin() as db:
        db.execute(
            text("CREATE TABLE qa_search_items(id integer PRIMARY KEY, label text NOT NULL)")
        )
    visible = Source(
        "qa_items",
        "assets",
        "Тестовый каталог",
        ("qa_search_items",),
        """
        SELECT id::text AS key,label AS title, ARRAY['10.19.0.' || id, 'CODE-' || id] AS aliases,
            'public terms' AS body,'related hostname' AS related,'/assets/list' AS href,
            DATE '2026-12-01' AS observed_at, id = 2 AS historical FROM qa_search_items
    """,
    )
    private = Source(
        "qa_restricted",
        "radar",
        "Закрытый источник",
        ("qa_search_items",),
        "SELECT 'private' AS key,'protected name' AS title",
        requires=("vm",),
    )

    def file_docs(db, path):
        yield {"key": "material", "title": "test material", "href": "//foreign.example/"}
        yield FileGap()

    archive = Source("qa_file", "ad", "Снимки", ("qa_search_items",), loader=file_docs)
    sources = (visible, private, archive)
    # No real module triggers are reconfigured by this isolated control.
    with factory.begin() as db:
        db.execute(
            text("""CREATE TRIGGER stools_search_change AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
                    ON qa_search_items FOR EACH STATEMENT EXECUTE FUNCTION stools_search.changed()""")
        )
        for s in sources:
            db.execute(
                text("INSERT INTO stools_search.source(source,signature) VALUES(:k,:sig)"),
                {"k": s.key, "sig": worker.signature(s)},
            )
    monkeypatch.setattr(worker, "SOURCES", sources)
    monkeypatch.setattr(worker, "BY_KEY", {s.key: s for s in sources})
    monkeypatch.setattr(search, "SOURCES", sources)
    with factory.begin() as db:
        db.execute(
            text(
                "INSERT INTO qa_search_items SELECT n,'Fixture product '||n FROM generate_series(1,28)n"
            )
        )

    def refresh():
        for _ in range(5):
            if not worker.process_one(factory, tmp_path):
                break

    refresh()

    def find(term, rights=None, **kw):
        with factory() as db:
            return search.search_index(
                db, search.IndexQuery(query=term, **kw), rights or {"assets": "read"}
            )

    yield SimpleNamespace(find=find, factory=factory, refresh=refresh)
    with factory.begin() as db:
        db.execute(text("DROP TABLE qa_search_items"))
        for table in ("literal", "document", "address", "source"):
            db.execute(
                text(f"DELETE FROM stools_search.{table} WHERE source=ANY(:keys)"),
                {"keys": [s.key for s in sources]},
            )
        db.execute(text("DELETE FROM stools_search.change WHERE relation='qa_search_items'"))


def test_index_matches_pages_dates_and_access(isolated):
    find = isolated.find
    assert find("code-17").items[0].reason == "exact"
    assert find("ixture").items[0].reason == "name"
    assert find("public terms").items[0].reason == "text"
    assert find("related hostname").items[0].reason == "related"
    first = find("Fixture")
    second = find("Fixture", offset=20)
    assert first.has_more and len(first.items) == 20 and len(second.items) == 8
    assert len({r.key for r in (*first.items, *second.items)}) == 28
    assert find("10.19.0.0/24", summary=True).total == 28
    assert find("10.19.0.1").items[0].key == "1"
    assert find("Fixture", history="current", summary=True).total == 27
    assert find("Fixture", history="archive", since=date(2026, 12, 1)).items[0].key == "2"
    assert find("Fixture", until=date(2026, 11, 30), summary=True).total == 0
    assert find("protected", {"radar": "read"}, summary=True).sources == []
    assert find("protected", {"radar": "read", "vm": "read"}).items[0].source == "qa_restricted"
    with pytest.raises(HTTPException) as e:
        find("protected", source="qa_restricted")
    assert e.value.status_code == 404
    material = find("test material", {"ad": "read"})
    assert (
        material.items[0].href is None
        and material.sources[0].status == "partial"
        and material.sources[0].missing == 1
    )
    assert find("%_").items == []


def test_index_transactional_refresh(isolated):
    with isolated.factory() as db:
        db.execute(text("UPDATE qa_search_items SET label='uncommitted' WHERE id=1"))
        db.rollback()
    assert isolated.find("uncommitted").items == []
    with isolated.factory.begin() as db:
        db.execute(text("UPDATE qa_search_items SET label='changed name' WHERE id=1"))
        db.execute(text("DELETE FROM qa_search_items WHERE id=2"))
    assert isolated.find("Fixture").sources[0].status == "pending"
    isolated.refresh()
    assert isolated.find("changed name").items[0].key == "1"
    assert all(hit.key != "2" for hit in isolated.find("code-2").items)
    assert not isolated.find("10.19.0.2").items
    with isolated.factory.begin() as db:
        db.execute(text("TRUNCATE qa_search_items"))
    isolated.refresh()
    assert isolated.find("Fixture", summary=True).total == 0


def test_every_sql_projection_compiles(migrated_database):
    from api.platform.search.catalog import SOURCES

    with migrated_database.connect() as conn, conn.connection.driver_connection.cursor() as cur:
        for source in SOURCES:
            if not source.sql:
                continue
            cur.execute(f"SELECT * FROM ({source.sql.strip().rstrip(';')}) spec LIMIT 0")
            names = {field.name for field in cur.description}
            assert {"title", "key"} <= names <= worker._FIELDS.keys(), source.key


def test_frequent_postings_follow_permissions_and_refresh(isolated):
    from api.platform.search import frequent

    find = isolated.find
    keys = ["qa_items", "qa_restricted", "qa_file"]
    with isolated.factory.begin() as db:
        db.execute(
            text("INSERT INTO stools_search.frequent(term,frequency) VALUES('fixture',2000)")
        )
        assert frequent.refresh_one(db, keys, discover_terms=False)
        assert search._scope(db, {"assets": "read"}, "fixture")[2] == {"qa_items"}
    try:
        assert len(find("fixture").items) == 20
        assert len(find("fixture", offset=20).items) == 8
        assert find("fixture", summary=True).total == 28
        assert find("fixture", {"ad": "read"}, summary=True).total == 0
        with isolated.factory.begin() as db:
            db.execute(text("DELETE FROM qa_search_items WHERE id=2"))
        isolated.refresh()
        with isolated.factory() as db:
            assert not search._scope(db, {"assets": "read"}, "fixture")[2]
        assert find("fixture", summary=True).total == 27
        mixed = {"assets": "read", "ad": "read"}
        assert find("fixture", mixed, summary=True).total == 27
        assert len(find("fixture", mixed, offset=20).items) == 7
        assert find("fixture", mixed, offset=250).items == []
    finally:
        with isolated.factory.begin() as db:
            db.execute(text("DELETE FROM stools_search.frequent WHERE term='fixture'"))


def test_complete_identifiers_sparse_index(isolated):
    from api.platform.search import literals

    with isolated.factory.begin() as db:
        db.execute(
            text("""UPDATE qa_search_items SET label=CASE WHEN id=1
            THEN 'CVE-2025-12456' ELSE 'report CVE-2025-124560' END WHERE id IN (1,2)""")
        )
    isolated.refresh()
    keys = ["qa_items", "qa_file", "qa_restricted"]
    for _ in keys:
        with isolated.factory.begin() as db:
            assert literals.refresh_next(db, keys)
    with isolated.factory() as db:
        assert search._scope(db, {"assets": "read", "ad": "read", "radar": "read", "vm": "read"})[
            3
        ] == set(keys)
    result = isolated.find("CVE-2025-12456")
    assert [(i.key, i.reason) for i in result.items] == [("1", "exact")]
    assert isolated.find("CVE-2025-12456", {"ad": "read"}, summary=True).total == 0
    assert isolated.find("10.19.0.1", summary=True).total == 1
    assert isolated.find("10.19.0.0/24", summary=True).total == 28
    assert isolated.find("10.19.0.0/24", history="archive", summary=True).total == 1
