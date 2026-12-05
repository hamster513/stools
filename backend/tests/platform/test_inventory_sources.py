"""Directory projections retain verifiable evidence and exclude private export fields."""

import gzip
import json
from io import BytesIO

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from api.platform.search.source_types import FileGap
from api.platform.search.sources_inventory_files import _ad_archives, _ksc_documents


def _export(root, snapshot, objects):
    with gzip.open(root / "ad" / f"{snapshot}.json.gz", "wt", encoding="utf-8") as stream:
        json.dump({"format": "stools-ad/1", "objects": objects}, stream)


def test_latest_directory_objects_and_missing_snapshots(tmp_path):
    (tmp_path / "ad").mkdir()
    common = {
        "dn": "CN=Policy,DC=example",
        "class": "groupPolicyContainer",
        "displayName": "Baseline GPO",
        "gpcFileSysPath": "secret-file-location",
        "private": "do-not-index",
    }
    old = {"dn": "OU=Previous,DC=example", "class": "organizationalUnit", "name": "Previous"}
    _export(tmp_path, 1, [common, old])
    _export(tmp_path, 3, [common])
    engine = create_engine("sqlite+pysqlite:///:memory:")
    with Session(engine) as db:
        db.execute(text("CREATE TABLE ad_domain (id INTEGER,dns_root TEXT)"))
        db.execute(
            text("CREATE TABLE ad_snapshot (id INTEGER,domain_id INTEGER,collected_at TEXT)")
        )
        db.execute(text("INSERT INTO ad_domain VALUES (1,'example'),(2,'other')"))
        db.execute(
            text(
                "INSERT INTO ad_snapshot VALUES (1,1,'2025-01-01'),(2,1,'2025-02-01'),(3,1,'2025-03-01'),(4,2,'2025-01-01'),(5,2,'2025-02-01')"
            )
        )
        _export(tmp_path, 4, [dict(common, displayName="Other GPO")])
        # A damaged most recent archive must not promote the preceding one to current.
        archive = tmp_path / "ad" / "5.json.gz"
        archive.write_bytes(gzip.compress(b'{"format":"stools-ad/1","objects":[]}')[:-7])
        rows = list(_ad_archives(db, tmp_path))
    docs = {row["title"]: row for row in rows if not isinstance(row, FileGap)}
    assert sum(isinstance(row, FileGap) for row in rows) == 2
    assert set(docs) == {"Baseline GPO", "Previous", "Other GPO"}
    assert docs["Baseline GPO"]["historical"] is False
    assert docs["Previous"]["historical"] and docs["Other GPO"]["historical"]
    assert docs["Previous"]["href"] == "/ad/domains/1/snapshots"
    assert len({doc["key"] for doc in docs.values()}) == 3
    assert "do-not-index" not in str(rows) and "secret-file-location" not in str(rows)


def test_ksc_archive_only_exposes_task_metadata_and_unrepresented_groups():
    record = {
        "format": "stools-ksc/1",
        "groups": [{"id": 1, "name": "Known"}, {"id": 2, "name": "Empty"}],
        "tasks": [
            {
                "TASK_UNIQUE_ID": "uuid-1",
                "TASK_NAME": "scan",
                "TASK_INFO_PARAMS": {
                    "type": "params",
                    "value": {
                        "DisplayName": {"type": "string", "value": "Inspection"},
                        "AuthCode": "never-index-this",
                    },
                },
            }
        ],
        "licenses": [
            {"KLLIC_PROD_NAME": "Security Product", "KLLIC_SERIAL": "private-licence-serial"}
        ],
        "policy_contents": {"raw": "full-private-settings"},
    }
    docs = list(_ksc_documents(BytesIO(json.dumps(record).encode()), {"1"}))
    assert {doc["title"] for _, doc, _ in docs} == {"Inspection", "Empty", "Security Product"}
    assert set(next(d["aliases"] for _, d, _ in docs if d["title"] == "Inspection")) == {
        "uuid-1",
        "scan",
        "Inspection",
    }
    for value in ("never-index-this", "private-licence-serial", "full-private-settings"):
        assert value not in str(docs)
