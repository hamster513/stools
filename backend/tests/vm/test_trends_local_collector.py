import json
from unittest.mock import Mock

import dns.exception
import dns.resolver
import httpx
import pytest

from api.db.models import AppSetting
from api.modules.vm.services.trends import settings, sync
from api.platform.secret_fields import put_setting

BASE = "/api/vm/trends"
LOCAL = "https://threat-collector:8443"
REMOTE = "https://collector.example.test"


def test_discovery_uses_only_the_compose_resolver(monkeypatch):
    resolver = Mock(nameservers=["192.0.2.53"])
    monkeypatch.setattr(dns.resolver, "Resolver", lambda: resolver)
    assert settings.local_collector_url() == ""
    resolver.resolve_name.assert_not_called()
    resolver.nameservers = ["127.0.0.11"]
    resolver.resolve_name.return_value.addresses.return_value = ["2001:db8::1"]
    assert settings.local_collector_url() == LOCAL
    resolver.resolve_name.assert_called_once_with("threat-collector.", lifetime=1.0, search=False)
    for failure in (dns.resolver.NXDOMAIN, dns.exception.Timeout):
        resolver.resolve_name.side_effect = failure
        assert settings.local_collector_url() == ""


@pytest.mark.parametrize("existing", [False, True])
def test_available_local_default_is_read_only(auth_client, db_session, monkeypatch, existing):
    if existing:
        put_setting(db_session, settings.SETTING_KEY, '{"mode":"online","url":""}', None)
    monkeypatch.setattr(settings, "local_collector_url", lambda: LOCAL)
    shown = auth_client.get(BASE + "/settings").json()
    assert shown["url"] == LOCAL and shown["local_default"]
    assert not shown["configured"] and not shown["token_set"]
    assert "токен" in auth_client.post(BASE + "/settings/test", json={"url": ""}).json()["message"]
    assert auth_client.post(BASE + "/sync").status_code == 400
    row = db_session.get(AppSetting, settings.SETTING_KEY)
    assert (row is not None) == existing
    if row:
        assert json.loads(row.value_json)["url"] == ""


def test_absent_offline_and_explicit_addresses(auth_client, monkeypatch):
    monkeypatch.setattr(settings, "local_collector_url", lambda: "")
    assert auth_client.get(BASE + "/settings").json()["url"] == ""

    def unexpected_lookup():
        pytest.fail("A saved address and Offline must skip discovery")

    monkeypatch.setattr(settings, "local_collector_url", unexpected_lookup)
    for mode, url in (("offline", ""), ("online", REMOTE)):
        saved = auth_client.put(BASE + "/settings", json={"mode": mode, "url": url})
        assert saved.status_code == 200 and saved.json()["url"] == url
        fresh = auth_client.get(BASE + "/settings").json()
        assert fresh["url"] == url and not fresh["local_default"]


def test_local_token_is_bound_to_the_selected_endpoint(auth_client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "local_collector_url", lambda: LOCAL)
    # Older settings could retain an encrypted token after clearing the URL.
    orphan = settings.merge_connection(settings.TrendConnection(), settings.TrendConnection(url=REMOTE, token="old"))
    put_setting(db_session, settings.SETTING_KEY, orphan.model_copy(update={"url": ""}).model_dump_json(), None)
    shown = auth_client.get(BASE + "/settings").json()
    assert shown["local_default"] and not shown["token_set"] and not shown["configured"]
    assert not settings.load_connection(db_session).unsealed().token

    requests = []

    def reply(request):
        requests.append((str(request.url), request.headers.get("authorization")))
        return httpx.Response(200, json={"protocol_version": 2})

    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(**kw, transport=httpx.MockTransport(reply)))
    probe = auth_client.post(BASE + "/settings/test", json={"url": "", "token": "local"}).json()
    assert probe["ok"] and requests == [(LOCAL + "/api/v1/info", "Bearer local")]
    assert not auth_client.get(BASE + "/settings").json()["token_set"]
    saved = auth_client.put(BASE + "/settings", json={"token": "local"}).json()
    assert saved["url"] == LOCAL and saved["configured"]
    db_session.expire_all()
    connection = settings.load_connection(db_session).unsealed()
    assert connection.url == LOCAL and connection.token == "local"
    assert not auth_client.post(BASE + "/settings/test", json={"url": REMOTE}).json()["ok"]
    assert auth_client.put(BASE + "/settings", json={"url": REMOTE}).status_code == 422
    assert len(requests) == 1
    auth_client.put(BASE + "/settings", json={"url": REMOTE, "token": "remote"}).raise_for_status()
    reset = auth_client.put(BASE + "/settings", json={"url": ""}).json()
    assert reset["local_default"] and not reset["token_set"] and not reset["configured"]


def test_sync_receives_from_the_same_address_as_the_form(auth_client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "local_collector_url", lambda: LOCAL)
    address = auth_client.get(BASE + "/settings").json()["url"]
    auth_client.put(BASE + "/settings", json={"token": "local"}).raise_for_status()
    requests = []
    identity = {"protocol_version": 2, "collector_id": "local", "epoch": "one"}

    def reply(request):
        requests.append((str(request.url).split("?")[0], request.headers["authorization"]))
        if request.url.path == "/api/v1/info":
            return httpx.Response(200, json={**identity, "last_seq": 0})
        return httpx.Response(200, json={**identity, "until_seq": 0, "next_cursor": 0, "has_more": False, "events": []})

    client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client(**kw, transport=httpx.MockTransport(reply)))
    monkeypatch.setattr(sync, "run_job", lambda job_id, work: work(db_session, Mock()))
    sync.start_trend_sync(db_session, "test", lambda callback: callback())
    assert requests == [(address + "/api/v1/info", "Bearer local"), (address + "/api/v1/changes", "Bearer local")]
