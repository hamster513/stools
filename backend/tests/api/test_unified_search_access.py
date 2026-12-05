"""Exercise the real session, role resolution and search router on the test database."""

from sqlalchemy import text

from api.db.base import get_sessionmaker
from api.platform.search import index_query
from api.platform.search.catalog import signature
from api.platform.search.source_types import Source


def test_index_filters_hits_counts_and_requested_source(client, client_as, monkeypatch):
    lookup = "/api/search/index"
    asset = Source("qa_http_asset", "assets", "Активы", (), "SELECT 1")
    linked = Source("qa_http_link", "vm", "Связь VM", (), "SELECT 2", requires=("assets",))
    monkeypatch.setattr(index_query, "SOURCES", (asset, linked))
    factory = get_sessionmaker()
    assert client.post(lookup, json={"query": "searchfixture"}).status_code == 401
    reader = client_as({"assets": "read"})
    analyst = client_as({"assets": "read", "vm": "read"})
    try:
        with factory.begin() as db:
            for s in (asset, linked):
                db.execute(
                    text("""INSERT INTO stools_search.source(source,signature,indexed,indexed_at)
                    VALUES(:source,:signature,1,now())"""),
                    {"source": s.key, "signature": signature(s)},
                )
                db.execute(
                    text("""INSERT INTO stools_search.document
                    (source,key,title,names,aliases,body,related,historical,words,relation_words)
                    VALUES(:source,'test','searchfixture','searchfixture',ARRAY['searchfixture'],
                        :evidence,'',false,to_tsvector('simple','searchfixture'),''::tsvector)"""),
                    {"source": s.key, "evidence": s.label},
                )
        for client_, expected in ((reader, {asset.key}), (analyst, {asset.key, linked.key})):
            page = client_.post(lookup, json={"query": "searchfixture"})
            assert page.status_code == 200
            assert {row["source"] for row in page.json()["items"]} == expected
            assert {s["source"] for s in page.json()["sources"]} == expected
            summary = client_.post(lookup, json={"query": "searchfixture", "summary": True}).json()
            assert summary["total"] == len(expected)
            assert {s["source"]: s["count"] for s in summary["sources"]} == dict.fromkeys(
                expected, 1
            )
        assert (
            reader.post(lookup, json={"query": "searchfixture", "source": linked.key}).status_code
            == 404
        )
    finally:
        with factory.begin() as db:
            for table in ("document", "source"):
                db.execute(
                    text(f"DELETE FROM stools_search.{table} WHERE source=ANY(:keys)"),
                    {"keys": [asset.key, linked.key]},
                )
