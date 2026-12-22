"""Синтетические примеры. Сетевая проверка совместимости здесь не выполняется."""

import datetime as dt
import json
from types import SimpleNamespace

import httpx
import pytest

from api.modules.assets.models import Asset, AssetObservation
from api.modules.siem.monitoring import identity
from api.modules.vm.services.settings import Connection

UID = "4ea1b8c5-fcac-484e-a265-e248eb910b99"
OTHER = "b73edc52-7331-44b7-9724-c0e2e786cec7"
SEEN = dt.datetime(2026, 11, 1, tzinfo=dt.UTC)
STAMP = int(SEEN.timestamp() * 1000)
DC = {
    "id": 1,
    "name": "dc",
    "fqdn": "dc.example.org",
    "ip": "192.0.2.1",
    "seen_at": SEEN.isoformat(),
    "uuid": UID,
}
WEB = {
    "id": 2,
    "name": "web",
    "fqdn": "web.example.org",
    "ip": "192.0.2.2",
    "seen_at": SEEN.isoformat(),
    "uuid": "",
}


@pytest.mark.parametrize(
    ("row", "result"),
    [
        ({"uuid": UID.upper()}, (1, "uuid")),
        ({"host": "DC.EXAMPLE.ORG."}, (1, "fqdn")),
        ({"host": "dc"}, (None, "unmatched")),
        ({"ip": DC["ip"], "host": "DC"}, (1, "ip")),
        ({"ip": DC["ip"], "host": "proxy"}, (None, "conflict")),
        ({"ip": DC["ip"], "host": "other.example.org"}, (None, "conflict")),
        ({"ip": WEB["ip"], "host": DC["fqdn"]}, (None, "conflict")),
        ({"uuid": UID, "ip": "192.0.2.99"}, (None, "conflict")),
        ({"uuid": UID, "ip": WEB["ip"]}, (None, "conflict")),
        ({"uuid": OTHER, "host": DC["fqdn"]}, (None, "conflict")),
        ({"uuid": OTHER, "host": WEB["fqdn"]}, (2, "fqdn")),
        ({"host": DC["fqdn"], "ip": "192.0.2.99"}, (None, "conflict")),
        ({"ip": DC["ip"], "last_ms": STAMP + 31 * 86400000}, (None, "stale")),
        ({}, (None, "unmatched")),
    ],
)
def test_match_evidence(row, result):
    matcher = identity.Matcher([DC, WEB])
    assert matcher.match({"last_ms": STAMP, **row}) == result


@pytest.mark.parametrize("field", ["uuid", "ip", "fqdn"])
def test_duplicate_is_never_merged(field):
    matcher = identity.Matcher([DC, {**WEB, field: DC[field]}])
    event = {"host" if field == "fqdn" else field: DC[field]}
    assert matcher.match(event) == (None, "ambiguous")


def test_address_needs_its_own_recent_observation():
    shared = dict(DC, ambiguous_ips=[DC["ip"]])
    event = {"ip": DC["ip"], "last_ms": STAMP}
    assert identity.Matcher([shared]).match(event) == (None, "ambiguous")
    for item in (dict(DC, ip_seen={}), dict(DC, seen_at="")):
        assert identity.Matcher([item]).match(event) == (None, "stale")


def test_pilot_without_events_and_collision_outside_selection(db_session):
    db = db_session
    a = Asset(name="linux", os="Linux", ip="192.0.2.3")
    b = Asset(name="app", os="Microsoft Windows Server 2022", ip=WEB["ip"])
    dc = Asset(name="main", fqdn=DC["fqdn"], ip=DC["ip"], last_seen=SEEN)
    db.add_all([a, b, dc])
    db.flush()
    db.add_all(
        [
            Asset(name="merged", merged_into=dc.id, ip=DC["ip"]),
            AssetObservation(
                asset_id=dc.id,
                source="ad",
                source_key="ad-1",
                seen_at=SEEN,
                extra={"dc": True},
                ip=dc.ip,
            ),
            AssetObservation(
                asset_id=a.id,
                source="vm",
                source_key="old|192.0.2.1",
                seen_at=SEEN,
                gone_at=SEEN,
                ips=[dc.ip],
            ),
        ]
    )
    db.flush()
    assert [row["id"] for row in identity.candidates(db, "", 2)] == [dc.id, b.id]
    assert [row["id"] for row in identity.candidates(db, "LIN")] == [a.id]
    assert identity.candidates(db, "%") == []
    assert identity.targets(db, []) == []
    selected = identity.targets(db, [b.id, dc.id, -1, b.id])
    assert [row["id"] for row in selected] == [b.id, dc.id]
    assert selected[1]["dc"] and selected[1]["ambiguous_ips"] == [dc.ip]
    assert json.loads(json.dumps(selected)) == selected
    assert {row["id"] for row in identity.inventory(db)} == {a.id, b.id, dc.id}


def _settings(monkeypatch, host="mp.example.org"):
    conn = Connection(host=host, api_token="test")
    monkeypatch.setattr(identity, "vm_settings", lambda _: SimpleNamespace(connection=conn))
    monkeypatch.setattr(Connection, "unsealed", lambda self: self)


def test_separate_vm_export_is_filtered_bounded_and_read_only(monkeypatch):
    _settings(monkeypatch)
    csv = f"Host.@id;Host.Fqdn;Host.Hostname;Host.IpAddress\n{UID};web.example.org;web;192.0.2.2\n"
    queries = []

    def respond(request):
        if request.method == "POST":
            queries.append(json.loads(request.content)["pdql"])
            return httpx.Response(200, json={"token": "test-token"})
        if request.url.path.endswith("/row_count"):
            return httpx.Response(200, json={"rowCount": 1})
        return httpx.Response(200, text=csv)

    monkeypatch.setattr(
        identity,
        "make_client",
        lambda *args, **kwargs: httpx.Client(transport=httpx.MockTransport(respond)),
    )
    result, _ = identity.enrich_vm(None, [WEB], "MP.EXAMPLE.ORG")
    assert result[0]["uuid"] == UID and WEB["uuid"] == ""
    assert len(queries) == 1
    assert "Host.@id" in queries[0] and "filter(Host.Fqdn = 'web.example.org')" in queries[0]
    assert queries[0].endswith("limit(2)")


def test_vm_disabled_different_installation_or_unsafe_name_never_queries(monkeypatch):
    def forbidden(*args):
        pytest.fail("unexpected VM request")

    monkeypatch.setattr(identity, "_vm_rows", forbidden)
    _settings(monkeypatch, host="")
    assert identity.enrich_vm(None, [WEB], "mp.example.org")[0] == [WEB]
    _settings(monkeypatch)
    assert identity.enrich_vm(None, [WEB], "other.example.org")[0] == [WEB]
    unsafe = dict(WEB, fqdn="x.example.org' or '1' = '1")
    assert identity.enrich_vm(None, [unsafe], "mp.example.org")[0] == [unsafe]


def test_vm_rejects_conflict_duplicates_and_truncation(monkeypatch):
    _settings(monkeypatch)
    items = [dict(DC, uuid=""), WEB]
    web = dict(zip(identity._VM_COLUMNS, [UID, WEB["fqdn"], "web", WEB["ip"]], strict=True))
    dc = dict(zip(identity._VM_COLUMNS, [UID, DC["fqdn"], "dc", DC["ip"]], strict=True))
    for rows in (
        [dc, web],
        [web, web, web],
        [{**web, "Host.IpAddress": DC["ip"]}],
        [{**web, "Host.@id": "invalid"}],
        [web, {**web, "Host.@id": OTHER}],
    ):
        monkeypatch.setattr(identity, "_vm_rows", lambda *_, response=rows: response)
        assert identity.enrich_vm(None, items, "mp.example.org")[0] == items


def test_vm_failure_does_not_expose_details(monkeypatch):
    _settings(monkeypatch)

    def fail(*args):
        raise ValueError("private-server-response")

    monkeypatch.setattr(identity, "_vm_rows", fail)
    result, note = identity.enrich_vm(None, [WEB], "mp.example.org")
    assert result == [WEB] and note and "private-server-response" not in note
