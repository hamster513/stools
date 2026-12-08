"""Export the filtered host list and its current owners in the same read snapshot."""
import datetime as dt
import io

import pytest
from openpyxl import load_workbook
from sqlalchemy import event, select
from sqlalchemy.orm import Session

from api.modules.assets.models import Asset, AssetObservation, AssetUser, AssetUserHost
from api.modules.assets.services.assets import recompute
from api.modules.assets.services.export_owners import page_owners
from api.modules.assets.services.list_query import Query, export_items
from api.modules.assets.services.read_model import refresh
from api.timeutil import utcnow
from tests.export_check import csv_rows

URL = "/api/assets/assets/export"
HEADERS = ["ID актива", "FQDN / имя хоста", "Основной владелец (InventoryFeed)",
           "Резервный владелец (InventoryFeed)", "Владелец устройства (KSC)"]


@pytest.fixture
def hosts(db_session):
    db, now = db_session, utcnow()
    full = Asset(name="host", name_key="host", fqdn="host.example.test", ip="192.0.2.1")
    blank = Asset(name="host", name_key="host", ip="192.0.2.2")
    known = Asset(name="known", name_key="known", ip="192.0.2.3")
    db.add_all([full, blank, known])
    db.flush()
    owner = AssetUser(sam="alpha", display_name="Current Keeper", domain="example.test")
    second = AssetUser(sam="beta")
    old = AssetUser(sam="obsolete")
    other = AssetUser(sam="session-only")
    db.add_all([owner, second, old, other])
    db.flush()
    old.merged_into = owner.id

    def observe(asset, source, key, extra, *, days=0, gone=False, os=""):
        db.add(AssetObservation(asset_id=asset.id, source=source, source_key=key,
            name=asset.name, fqdn=asset.fqdn, ip=asset.ip, os=os, extra=extra,
            seen_at=now - dt.timedelta(days=days), gone_at=now if gone else None))

    observe(full, "inventoryfeed", "i-old", {"format": "xlsx", "fields": {
        "Primary owner": "old login", "Secondary owner": "=1+2"},
        "owners": {"Primary owner": {"user_id": old.id, "raw": "old login", "name": "Old Keeper"}}}, days=1)
    observe(full, "inventoryfeed", "i-new", {"fields": {"Primary owner": "  "}})
    observe(full, "inventoryfeed", "i-gone", {"fields": {"Primary owner": "removed"}}, gone=True)
    observe(full, "ksc", "k-full", {"users_collected": True})
    observe(blank, "ksc", "k-blank1", {"users_collected": True})
    observe(blank, "ksc", "k-blank2", {"users_collected": False})
    observe(known, "vm", "v-known", {"os_name": "Debian GNU/Linux", "os_version": "12.8"}, os="Linux")
    for who, kind, gone, asset in (
        (owner, "owner", False, full), (second, "owner", False, full),
        (other, "session", False, full), (other, "local_group", False, full),
        (other, "owner", True, full), (old, "owner", False, full), (second, "owner", False, blank),
    ):
        db.add(AssetUserHost(asset_id=asset.id, user_id=who.id, source="ksc", kind=kind,
                             active=False, seen_at=now, gone_at=now if gone else None))
    db.flush()
    for a in (full, blank, known):
        recompute(db, a)
    db.commit()
    refresh(db, now=now)
    db.commit()
    return full.id, blank.id, known.id


def test_missing_os_csv_xlsx_match_filtered_ids_and_current_card_owners(hosts, client_as):
    full, blank, known = hosts
    reader = client_as({"assets": "read"})
    params = {"os_version_missing": "true"}
    listed = reader.get("/api/assets/assets", params=params)
    assert listed.status_code == 200
    ids = [row["id"] for row in listed.json()["items"]]
    assert set(ids) == {full, blank}
    card = reader.get(f"/api/assets/assets/{full}").json()
    assert {row["sam"] for row in card["users"] if row["kind"] == "owner" and not row["gone"]} == {"alpha", "beta"}
    assert reader.get(f"/api/assets/assets/{blank}").json()["users"] is None

    csv = csv_rows(reader, URL, **params)
    assert csv[0][:5] == HEADERS
    assert [int(r[0]) for r in csv[1:]] == ids
    by_id = {int(r[0]): r for r in csv[1:]}
    assert by_id[full][1:5] == ["host.example.test", "Current Keeper", "'=1+2",
                                 "example.test\\alpha (Current Keeper); beta"]
    assert by_id[blank][1:5] == ["host", "", "", ""]
    assert known not in by_id
    xlsx = reader.get(URL, params={**params, "format": "xlsx"})
    assert xlsx.status_code == 200
    workbook = load_workbook(io.BytesIO(xlsx.content), read_only=True)
    sheet = workbook.active
    rows = list(sheet.rows)
    assert [cell.value for cell in rows[0]][:5] == HEADERS
    assert [r[0].value for r in rows[1:]] == ids
    by_xlsx = {r[0].value: r for r in rows[1:]}
    assert [cell.value for cell in by_xlsx[full][1:5]] == [
        "host.example.test", "Current Keeper", "=1+2", "example.test\\alpha (Current Keeper); beta"]
    assert by_xlsx[full][3].data_type == "s"
    assert [cell.value for cell in by_xlsx[blank][1:5]] == ["host", None, None, None]
    workbook.close()
    normal = csv_rows(reader, URL)
    assert normal[0] == ["Имя", "IP", "Сеть", "Зона", "ОС", "Источники", "Виден", "Расхождения"]
    assert csv_rows(reader, URL, os_version_missing="false")[0] == normal[0]
    denied = client_as({"vm": "admin"})
    for fmt in ("csv", "xlsx"):
        assert denied.get(URL, params={**params, "format": fmt}).status_code == 403


def test_owner_queries_are_bounded_per_page(db_session, hosts):
    def count_queries(ids):
        statements = []

        def capture(conn, cursor, statement, params, context, many):
            statements.append(statement)

        connection = db_session.connection()
        event.listen(connection, "before_cursor_execute", capture)
        try:
            page_owners(db_session, ids)
        finally:
            event.remove(connection, "before_cursor_execute", capture)
        return len(statements)

    assert count_queries(hosts[:1]) == count_queries(hosts) == 4


def test_missing_os_export_freezes_owners_and_filter_across_pages(db_session, hosts, monkeypatch):
    full, blank, _ = hosts
    original = Query.ids
    monkeypatch.setattr(Query, "ids", lambda self, *, limit, offset: original(self, limit=1, offset=offset))
    stream = export_items(db_session, os_version_missing=True)
    first = next(stream)
    target = blank if first["id"] == full else full
    with Session(db_session.get_bind()) as writer:
        asset = writer.get(Asset, target)
        writer.add(AssetObservation(asset_id=target, source="vm", source_key="new", name=asset.name,
            seen_at=utcnow(), os="Linux", extra={"os_name": "Debian GNU/Linux", "os_version": "12.8"}))
        writer.add(AssetObservation(asset_id=target, source="inventoryfeed", source_key="changed", name=asset.name,
            seen_at=utcnow(), extra={"fields": {"Primary owner": "new during export"}}))
        writer.flush()
        recompute(writer, asset)
        writer.commit()
    rest = list(stream)
    assert [row["id"] for row in rest] == [target]
    assert rest[0].get("primary_owner") == ("Current Keeper" if target == full else None)
    assert [row["id"] for row in export_items(db_session, os_version_missing=True)] == [first["id"]]
    assert db_session.scalar(select(Asset.id).where(Asset.id == target)) == target
