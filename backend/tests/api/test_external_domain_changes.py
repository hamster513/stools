import hashlib
import uuid
from urllib.parse import parse_qs, urlsplit

from api.modules.assets.external_scan_models import (
    ExternalScanBundle,
    ExternalScanImport,
    ExternalScanResult,
)
from api.platform.change_analysis import router
from tests.api.test_change_analysis import instant, ready, request
from tests.assets.test_external_collection import site

SOURCE = "external_domains"
HOST = "web.example.org"
HOME = "https://" + HOST + "/"


def scan(db, hour, *pages, scanner="v1"):
    uid = str(uuid.uuid4())
    db.add(ExternalScanBundle(id=uid, created_by="reader", manifest={}))
    db.flush()
    batch = ExternalScanImport(bundle_id=uid, run_id=uid, digest=hashlib.sha256(uid.encode()).hexdigest(),
                               imported_by="reader", filename="report.zip",
                               metadata_json={"manifest": {"scanner_sha256": scanner}, "reports": []})
    db.add(batch)
    db.flush()
    observations = [ExternalScanResult(import_id=batch.id, target=p["target"], domain=urlsplit(p["target"]).hostname,
                                       scanned_at=instant(hour), data=p) for p in pages]
    db.add_all(observations)
    db.commit()
    return observations[0].id


def test_history_groups_by_url_links_the_exact_report_across_pages_and_scopes_access(client_as, db_session, monkeypatch):
    first = scan(db_session, 0, site(HOME), site("http://" + HOST + "/"))
    second = site(HOME)
    second["technologies"] = [{"name": "nginx", "version": "1.27"}, {"name": "jQuery", "version": "3.7.1"}]
    second["tls"] = {"issuer": "New CA"}
    other = "https://other.example.org/"
    scan(db_session, 1, second, site(other))
    for hour in range(2, 13):
        scan(db_session, hour, second)
    reader = client_as({"radar": "read"})
    data = ready(reader, 0, 14, source=SOURCE, domain=HOST.upper() + ".")
    assert {e["field"] for e in data["items"]} == {"Версии · nginx", "Обнаружена технология · jQuery", "Сертификат TLS"}
    assert data["coverage"][0]["comparisons"] == 12
    event = next(e for e in data["items"] if e["field"] == "Версии · nginx")
    assert (event["before"], event["after"]) == (["1.26"], ["1.27"])
    assert event["previous"]["id"] == first
    for ref in (event["previous"], event["current"]):
        url = urlsplit(ref["href"])
        assert url.path == "/radar/domains"
        assert parse_qs(url.query) == {"domain": [HOST], "tab": ["history"], "report": [str(ref["id"])]}
        endpoint = "/api/radar/external-domains/" + HOST + "/reports"
        response = reader.get(endpoint, params={"report_id": ref["id"]}).json()
        assert response["offset"] == 10 and ref["id"] in [v["id"] for v in response["items"]]
        assert reader.get(endpoint.replace(HOST, "other.example.org"), params={"report_id": ref["id"]}).status_code == 404
    assert ready(reader, 0, 14, domain="other.example.org")["items"] == []
    assert ready(reader, 0, 14)["items"] == data["items"]
    assert request(reader, 0, 14, domain="bad").status_code == 422
    assert request(client_as({"vm": "read"}), 0, 14, source=SOURCE).status_code == 403
    monkeypatch.setattr(router, "active_package", lambda db: "a" * 32)
    assert request(reader, 0, 14, source=SOURCE).status_code == 409
    assert ready(reader, 0, 14)["items"] == []


def test_missing_or_changed_coverage_does_not_remove_technology(client_as, db_session):
    child = site(HOME + "account")
    scan(db_session, 0, site(HOME, pages=[child]))
    partial = site(HOME)
    partial.update(technologies=[], scan_status="partial", errors=["duration_limit"])
    scan(db_session, 1, partial)
    clean = site(HOME)
    clean["technologies"] = []
    scan(db_session, 2, clean)
    scan(db_session, 3, site(HOME))
    scan(db_session, 4, clean, scanner="v2")
    reader = client_as({"radar": "read"})
    data = ready(reader, 0, 5, source=SOURCE)
    assert [e["field"] for e in data["items"]].count("Состояние сбора") == 2
    assert data["coverage"][0]["partial"] >= 2
    assert not any("не обнаружена" in e["field"] for e in data["items"])
    assert len(ready(reader, 3, 4, source=SOURCE)["items"]) == 1
    scan(db_session, 5, site(HOME), scanner="v2")
    scan(db_session, 6, clean, scanner="v2")
    event, = ready(reader, 6, 7, source=SOURCE)["items"]
    assert event["field"] == "Технология больше не обнаружена · nginx"
    scan(db_session, 7, site(HOME), scanner="v3")
    page = ready(reader, 7, 8, source=SOURCE)
    assert page["items"][0]["field"] == "Обнаружена другим комплектом · nginx"
    assert page["coverage"][0]["partial"] == 1


def test_changes_bind_versions_to_final_page_and_ignore_ambiguous_simultaneous_scans(client_as, db_session):
    login = "https://login.example.org/"
    old = site(HOME + "app")
    redirect = site(HOME + "app")
    redirect["final_url"] = login
    redirect["http"]["redirects"] = [{"to_url": login + "?key=private", "status_code": 302}]
    redirect["technologies"] = [{"name": "Vue", "version": "2.7"}]
    scan(db_session, 0, site(HOME, pages=[old]))
    scan(db_session, 1, site(HOME, pages=[redirect]))
    updated = {**redirect, "technologies": [{"name": "Vue.js", "version": "unknown",
                                            "version_observations": [{"kind": "file", "version": "3.5"}]}]}
    scan(db_session, 2, site(HOME, pages=[updated]))
    reader = client_as({"radar": "read"})
    first, = ready(reader, 1, 2, source=SOURCE)["items"]
    assert first["field"] == "Цепочка перенаправлений" and first["after"] == [login]
    version, = ready(reader, 2, 3, source=SOURCE)["items"]
    assert version["field"] == "Версии · Vue.js" and login in version["label"]
    assert version["before"] == ["2.7"] and version["after"] == ["3.5"]
    scan(db_session, 2, site(HOME, pages=[old]))
    assert ready(reader, 2, 3, source=SOURCE)["items"] == []
