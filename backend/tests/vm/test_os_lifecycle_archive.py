"""Support calendars keep vendor phases and reject ambiguous or untrusted offline data."""

import copy
import io
import json
import zipfile
from pathlib import Path

import pytest

from api.modules.vm.core import os_lifecycle_archive as archive


def api(product, labels, releases):
    return json.dumps({"schema_version": "1.2.1", "result": {
        "category": "os", "name": product, "labels": dict(zip(("eoas", "eol", "eoes"), labels, strict=True)),
        "releases": releases,
    }}).encode()


def release(name, eol, extended=None, **extra):
    return {"name": name, "releaseDate": "2021-08-18", "isEol": False, "eolFrom": eol,
            "eoesFrom": extended, "isEoes": False if extended else None, **extra}


def collect(files):
    calls = []

    def fetch(url):
        assert url in archive.FETCH_URLS
        calls.append(url)
        if url not in files:
            raise OSError("Private proxy configuration")
        return files[url]

    catalog = archive.collect(fetch)
    assert set(archive.SOURCES.values()) <= set(calls)
    assert "Private proxy configuration" not in repr(catalog)
    return catalog


def table(rows):
    return ("<table>" + "".join(
        "<tr>" + "".join(f"<td>{value}</td>" for value in row) + "</tr>" for row in rows
    ) + "</table>")


DEBIAN_LABELS = ("Debian Security Support", "Debian LTS", "ELTS")
WINDOWS_LABELS = ("Active Support", "Security Support", "Extended Security Updates")
RED_HEADERS = ["Версия", "Номер релиза", "Список изменений", "Ссылка на образ", "MD5",
               "Дата релиза", "Срок поддержки версии"]
ASTRA_HEADERS = ["Вариант исполнения / децимальный номер", "Номер обновления",
                 "Сертификат соответствия ФСТЭК России", "Сертификат действителен до",
                 "Информация об окончании срока технической поддержки<sup>1</sup>"]


def test_ordinary_security_limited_support_and_entitlements_are_separate(tmp_path):
    files = {
        archive.SOURCES["windows-server"]: api("windows-server", WINDOWS_LABELS, [
            release("2019", "2029-01-09", eoasFrom="2024-01-09", latest={"name": "10.0.17763.8121"}),
            release("2012-r2", "2023-10-10", "2026-10-13", latest={"name": "6.3.9600"}),
        ]),
        archive.SOURCES["windows"]: api("windows", WINDOWS_LABELS, [
            release("11-24h2-w", "2026-10-13", latest={"name": "10.0.26100"}),
            release("11-24h2-e", "2027-10-12", latest={"name": "KB26100"}),
        ]),
        archive.SOURCES["debian"]: api("debian", DEBIAN_LABELS, [
            release("12", "2028-06-30", "2033-06-30", eoasFrom="2026-07-11"),
        ]),
        archive.SOURCES["ubuntu"]: api("ubuntu", ("Hardware & Maintenance", "Maintenance & Security Support",
                                                   "Expanded Security Maintenance"), [
            release("16.04", "2021-04-02", "2026-04-02", codename="Xenial Xerus", releaseDate="2016-04-21"),
        ]),
        archive.UBUNTU_POLICY_DATA: (
            b"version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy\n"
            b"16.04 LTS,Xenial Xerus,xenial,2015-10-22,2016-04-21,2021-04-30,2021-04-30,2026-04-23,2031-04-30\n"
        ),
    }
    catalog = collect(files)
    path = tmp_path / "calendar.zip"
    path.write_bytes(archive.encode_archive(catalog))
    assert archive.read_archive(path) == archive.read_archive(path.read_bytes()) == catalog
    records = {r["cycle"]: r for s in catalog["sources"] for r in s["records"]}
    assert (records["2019"]["standard_until"], records["2019"]["extension"]) == ("2029-01-09", "none")
    assert records["2019"]["build"] == "17763"
    assert (records["2012-r2"]["extension"], records["2012-r2"]["extended_until"]) == ("entitlement", "2026-10-13")
    assert records["11-24h2-w"]["standard_until"] != records["11-24h2-e"]["standard_until"]
    assert records["11-24h2-w"]["build"] == "26100"
    assert "build" not in records["11-24h2-e"]
    assert (records["12"]["limited_after"], records["12"]["standard_until"],
            records["12"]["extended_until"]) == ("2026-07-11", "2028-06-30", "2033-06-30")
    assert (records["16.04"]["standard_until"], records["16.04"]["extended_until"]) == ("2021-04-30", "2031-04-30")
    assert "2026-04-23" in records["16.04"]["source_note"]
    assert all(r["state"] == "unknown" for r in records.values())


def test_only_vendor_support_columns_supply_russian_os_dates():
    red = table([RED_HEADERS,
                 ["7.2", "7.2", "", "", "", "Май 2019", "31.08.2023"],
                 ["7.3", "7.3", "", "", "", "Фев. 2021",
                  "Основная поддержка — до&nbsp;31.12.2026<br>Ограниченная поддержка — до 31.12.2028"],
                 ["7.3.7", "", "", "", "Июль 2026"],
                 ["8", "8 (8.0)", "", "", "", "Фев. 2024", "Основная поддержка — до 31.12.2029"]])
    astra = (table([ASTRA_HEADERS, ["Операционная система специального назначения «Astra Linux Special Edition»"],
                    ["РУСБ.10015-01", "Очередное обновление 1.7", "2557<sup>2</sup>",
                     "27.01.2026<sup>3</sup>", "31.12.2029<sup>5</sup>"]])
             + '<div class="materials__item-title">Сертификат соответствия Astra Linux №2557 (обновление 1.8, 4.8)</div>')
    catalog = collect({archive.SOURCES["redos"]: red.encode(), archive.SOURCES["astra"]: astra.encode()})
    rows = {(r["product"], r["cycle"]): r for s in catalog["sources"] for r in s["records"]}
    assert set(rows) == {("redos", "7.2"), ("redos", "7.3"), ("redos", "8"), ("astra", "1.7"),
                         ("astra", "1.8"), ("astra", "4.8")}
    assert rows["redos", "7.2"]["standard_until"] == "2023-08-31"
    red73 = rows["redos", "7.3"]
    assert (red73["standard_until"], red73["extended_until"], red73["extension"]) == ("2026-12-31", "2028-12-31", "limited")
    assert rows["redos", "8"]["extended_until"] is None
    assert (rows["astra", "1.7"]["standard_until"], rows["astra", "1.7"]["extended_until"]) == (None, "2029-12-31")
    assert rows["astra", "1.7"]["extension"] == "entitlement"
    assert rows["astra", "1.8"]["state"] == "unknown" and rows["astra", "1.8"]["standard_until"] is None


def test_broken_empty_changed_or_future_sources_keep_their_own_diagnostics():
    d = release("12", "2028-06-30", eoasFrom="2026-07-11")
    inputs = {
        archive.SOURCES["redos"]: table([RED_HEADERS, ["7.3", "7.3", "", "", "", "", "в течение 5 лет"]]).encode(),
        archive.SOURCES["astra"]: table([ASTRA_HEADERS[1:]]).encode(),
        archive.SOURCES["windows"]: api("windows", WINDOWS_LABELS, []),
        archive.SOURCES["rhel"]: api("rhel", ("Full Support", "Maintenance Support", "Extended Life Cycle Support"),
                                    [release("11", "2050-01-01", releaseDate="2040-01-01")]),
        archive.SOURCES["debian"]: api("debian", DEBIAN_LABELS, [d, d]),
        archive.SOURCES["windows-server"]: api("windows-server", ("Active Support", "Updates", None), [d]),
    }
    catalog = collect(inputs)
    assert len(catalog["sources"]) == len(archive.SOURCES)
    assert all(s["error"] and s["records"] == [] for s in catalog["sources"])
    archive.validate_catalog(catalog, require_records=False)
    with pytest.raises(ValueError):
        archive.encode_archive(catalog)


def test_missing_calendar_dates_require_positive_source_evidence():
    rows = [
        release("13", None, eoasFrom=None, isEol=False),
        release("12", None, eoasFrom=None, isEol=True, isEoes=False),
        release("11", None, eoasFrom=None, isEol=True, isEoes=None),
    ]
    catalog = collect({archive.SOURCES["debian"]: api("debian", DEBIAN_LABELS, rows)})
    records = {r["cycle"]: r for s in catalog["sources"] for r in s["records"]}
    assert records["13"]["state"] == "supported"
    assert records["12"]["state"] == "unknown"
    assert records["12"]["extension"] == "entitlement" and records["12"]["extended_until"] is None
    assert records["11"]["state"] == "eol"
    del rows[0]["isEoes"]
    catalog = collect({archive.SOURCES["debian"]: api("debian", DEBIAN_LABELS, rows)})
    assert all(s["error"] and s["records"] == [] for s in catalog["sources"])


@pytest.fixture
def snapshot():
    catalog = collect({archive.SOURCES["debian"]: api("debian", DEBIAN_LABELS, [
        release("12", "2028-06-30", eoasFrom="2026-07-11"),
    ])})
    catalog["sources"] = [s for s in catalog["sources"] if s["records"]]
    return catalog


def zip_entries(entries):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as packed:
        for name, value in entries:
            packed.writestr(name, value)
    return data.getvalue()


@pytest.mark.parametrize(("field", "value"), [
    ("source_url", "https://www.debian.org.evil.invalid/releases/"),
    ("source_url", "javascript:void(0)"), ("source_url", "https://www.debian.org/other-path"),
    ("product", "ubuntu"), ("cycle", "../../../etc"), ("standard_until", "2028-02-31"),
    ("limited_after", "2032-01-01"), ("build", "26100"), ("unknown_field", 1),
    ("standard_until", True), ("state", "eol"), ("extension", "new"),
])
def test_offline_manifest_validates_fields_and_links(snapshot, field, value):
    snapshot["sources"][0]["records"][0][field] = value
    with pytest.raises(ValueError):
        archive.read_archive(zip_entries([(archive.MANIFEST_NAME, json.dumps({"kind": archive.KIND, **snapshot}))]))


def test_zip_bounds_entries_kind_and_duplicate_keys(snapshot, tmp_path: Path):
    raw = json.dumps({"kind": archive.KIND, **snapshot})
    oversized = tmp_path / "oversized.zip"
    oversized.write_bytes(b"X" * (archive.MAX_ARCHIVE_BYTES + 1))
    bad = [oversized, b"not zip", zip_entries([("manifest.json", raw)]),
           zip_entries([(archive.MANIFEST_NAME, raw), ("extra.json", "{}")]),
           zip_entries([(archive.MANIFEST_NAME, raw.replace(archive.KIND, "other-format"))]),
           zip_entries([(archive.MANIFEST_NAME, raw.replace('"kind":', '"kind": 1, "kind":'))]),
           zip_entries([(archive.MANIFEST_NAME, b" " * (archive.MAX_CATALOG_BYTES + 1))])]
    for data in bad:
        with pytest.raises(ValueError):
            archive.read_archive(data)
    for change in ("source", "record", "address", "stamp", "future"):
        invalid = copy.deepcopy(snapshot)
        source = invalid["sources"][0]
        if change == "source":
            invalid["sources"].append(source)
        elif change == "record":
            source["records"].append(source["records"][0])
        elif change == "address":
            source["source_url"] = "https://invalid.example/"
        elif change == "stamp":
            invalid["generated_at"] = "2001-13-40T00:00:00Z"
        else:
            invalid["generated_at"] = "2999-01-01T00:00:00Z"
        with pytest.raises(ValueError):
            archive.encode_archive(invalid)
