"""Anonymised events and wire responses. No SIEM connection is used."""

import json
from types import SimpleNamespace

import httpx
import pytest

from api.modules.siem.monitoring import collector as c

CONN = SimpleNamespace(host="https://siem.invalid/", api_token=" test ", verify_tls=True)
KEY = ["A", "192.0.2.1", "DC.EXAMPLE", "Vendor", "Product", None, "agent"]
PILOT = c.build_filter([{"uuid": "A", "ip": "192.0.2.1"}], False)


def reply(rows, more=False):
    return httpx.Response(200, json={"rows": rows, "hasMoreResults": more})


def row(n=1, first=10000, last=10000, key=KEY):
    return {"groups": key, "values": [n, first, last]}


def client(handler, cancel=lambda: None):
    return c.Collector(CONN, httpx.Client(transport=httpx.MockTransport(handler)), cancel)


@pytest.fixture(autouse=True)
def no_delay(monkeypatch):
    monkeypatch.setattr(c, "sleep", lambda _: None)


def test_pilot_uses_uuid_or_escaped_fallbacks():
    assert "event_src.asset" in PILOT and "192.0.2.1" in PILOT
    unsafe = 'x") | select(time) \\'
    expr = c.build_filter([{"name": unsafe, "fqdn": "dc.example", "ip": "192.0.2.1"}], False)
    assert json.dumps(unsafe) in expr
    assert "event_src.host" in expr and "dc.example" in expr
    assert "event_src.ip" in expr and "192.0.2.1" in expr
    for targets in ([], [{"id": 1, "uuid": " "}]):
        with pytest.raises(c.CollectorError, match="пилот"):
            c.build_filter(targets, False)
    assert c.build_filter([], True) == ""


def test_same_filter_control_and_aggregation():
    def handle(request):
        assert request.method == "POST"
        assert request.url.path == "/api/events/v3/events/aggregation"
        assert request.url.params["groupId"] == "-1"
        assert request.headers["authorization"] == "Bearer test"
        body = json.loads(request.content)
        assert (body["timeFrom"], body["timeTo"]) == (10, 11)
        assert body["filter"].startswith(f"filter({PILOT}) | ")
        group, control = c.statements(PILOT)
        if body["filter"] == control:
            assert "COUNT(*)" in control and "key:" not in control
            return reply([{"values": [3]}])
        assert body["filter"] == group
        return reply([row(), row(2.0, 10001, 10999)])

    collector = client(handle)
    assert collector.collect(10, 11, PILOT) == [
        {
            "uuid": "a",
            "ip": "192.0.2.1",
            "host": "dc.example",
            "vendor": "vendor",
            "product": "product",
            "subsystem": "",
            "generator": "agent",
            "count": 3,
            "first_ms": 10000,
            "last_ms": 10999,
        }
    ]
    assert collector.requests == 2


def test_empty_confirmed_by_control():
    assert client(lambda _: reply([])).collect(10, 11, "") == []


@pytest.mark.parametrize(
    "events",
    [
        [10000, 11500, 11999, 12000, 12000, 12001, 14000],
        [10000, 12000, 14000],
        [11000, 11001, 12000, 13999],
        [12000, 12000],
    ],
)
def test_inclusive_api_split_and_adjacent_windows(events):
    def handle(request):
        body = json.loads(request.content)
        a, b = body["timeFrom"], body["timeTo"]
        query = body["filter"]
        if b - a > 2:
            return reply([], True)
        matches = [ts for ts in events if a * 1000 <= ts <= b * 1000]
        if "key:" not in query:
            return reply([{"values": [len(matches)]}])
        if ", time]" in query:
            return reply([row(matches.count(t), t, t, [*KEY, t]) for t in sorted(set(matches))])
        return reply([row(len(matches), min(matches), max(matches))] if matches else [])

    collector = client(handle)
    for start, end in [(10, 12), (12, 14), (10, 14), (11, 12)]:
        expected = [ts for ts in events if start * 1000 <= ts < end * 1000]
        values = collector.collect(start, end, PILOT)
        assert [(r["count"], r["first_ms"], r["last_ms"]) for r in values] == (
            [(len(expected), min(expected), max(expected))] if expected else []
        )


@pytest.mark.parametrize("status,kind", [(401, "auth"), (403, "forbidden"), (405, "unsupported")])
def test_safe_error_without_retry(status, kind):
    collector = client(lambda _: httpx.Response(status, text="SECRET"))
    with pytest.raises(c.CollectorError) as err:
        collector.collect(10, 11, PILOT)
    assert err.value.kind == kind and "SECRET" not in str(err.value)
    assert collector.requests == 1


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"rows": []},
        {"rows": [], "hasMoreResults": 0},
        {"rows": [], "hasMoreResults": False, "errors": ["SECRET"]},
        {"rows": [], "hasMoreResults": True},
        {"rows": [row(first=10, last=11)], "hasMoreResults": False},
        {"rows": [row(True)], "hasMoreResults": False},
        {"rows": [row(key=["SECRET"])], "hasMoreResults": False},
    ],
)
def test_invalid_or_partial_answer_is_never_silence(payload):
    collector = client(lambda _: httpx.Response(200, json=payload))
    with pytest.raises(c.CollectorError) as err:
        collector.collect(10, 11, "")
    assert "SECRET" not in str(err.value)
    assert collector.requests <= 3


def test_count_mismatch_retries_entire_pair():
    responses = iter(
        [reply([row()]), reply([{"values": [2]}]), reply([row(2)]), reply([{"values": [2]}])]
    )
    collector = client(lambda _: next(responses))
    assert collector.collect(10, 11, PILOT)[0]["count"] == 2
    assert collector.requests == 4


def test_limit_even_if_flag_false(monkeypatch):
    monkeypatch.setattr(c, "GROUP_LIMIT", 1)
    collector = client(lambda _: reply([row()]))
    with pytest.raises(c.CollectorError) as err:
        collector.collect(10, 11, "")
    assert err.value.kind == "limit"


def test_timeout_bounded_and_cancel_before_control():
    def timeout(_):
        raise httpx.ReadTimeout("SECRET")

    collector = client(timeout)
    with pytest.raises(c.CollectorError, match="тайм") as err:
        collector.collect(10, 310, "")
    assert "SECRET" not in str(err.value)
    assert 1 < collector.requests <= c.MAX_REQUESTS

    def cancel():
        if collector.requests:
            raise InterruptedError

    collector = client(lambda _: reply([]), cancel)
    with pytest.raises(InterruptedError):
        collector.collect(10, 11, "")
    assert collector.requests == 1


def test_late_event_during_boundary_check_forces_reverification():
    def handle(request):
        query = json.loads(request.content)["filter"]
        if "key:" not in query:
            return reply([{"values": [2]}])
        if ", time]" in query:
            return reply([row(1, t, t, [*KEY, t]) for t in (10001, 11000)])
        return reply([row(2, 10000, 11000)])

    collector = client(handle)
    with pytest.raises(c.CollectorError) as err:
        collector.collect(10, 11, PILOT)
    assert err.value.kind == "mismatch"
    assert collector.requests == 8


def test_budget_per_window_and_total_requests(monkeypatch):
    monkeypatch.setattr(c, "MAX_REQUESTS", 2)
    responses = iter([reply([row()]), reply([{"values": [0]}]), reply([]), reply([])])
    collector = client(lambda _: next(responses))
    with pytest.raises(c.CollectorError) as err:
        collector.collect(10, 11, PILOT)
    assert err.value.kind == "budget" and collector.requests == 2
    assert collector.collect(11, 12, PILOT) == []
    assert collector.requests == 4


def test_separate_products_and_unidentified():
    rows = [row(key=k) for k in (KEY, [*KEY[:4], "Other", None, "agent"], [None] * 7)]
    responses = iter([reply(rows), reply([{"values": [3]}])])
    groups = client(lambda _: next(responses)).collect(10, 11, "")
    assert {(g["host"], g["product"]) for g in groups} == {
        ("dc.example", "product"),
        ("dc.example", "other"),
        ("", ""),
    }


@pytest.mark.parametrize("control", [[{}], [{"values": [1, 2]}], [{"values": [True]}]])
def test_bad_control(control):
    responses = iter([reply([row()]), reply(control)])
    with pytest.raises(c.CollectorError) as err:
        client(lambda _: next(responses)).collect(10, 11, "")
    assert err.value.kind == "shape"
