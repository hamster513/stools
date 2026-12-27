"""Proxy settings, secret lifecycle and egress selection at normal application entry points."""
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest

from api.crypto import decrypt
from api.db.models import AppSetting
from api.llm_settings import load_llm
from api.modules.attack.services import download_job
from api.modules.radar import scanfactory
from api.modules.vm.core import ref_updates
from api.modules.vm.services import refs
from api.outbound_proxy import KEY, load_proxy
from kbaudit.attack import deepseek, openrouter
from kbaudit.attack.provider import ModelError

PATH = "/api/settings/proxy"
FORM = {"enabled": True, "address": "http://proxy.example:3128", "auth": "basic",
        "username": "user@test", "password": "secret:@%/#"}
HANDLE = SimpleNamespace(stage=lambda *a, **kw: None, tick=lambda *a, **kw: None)


def test_proxy_password_lifecycle_and_admin_access(auth_client, client_as, db_session, monkeypatch):
    reader = client_as({"platform": "read"})
    for method, route in (("get", PATH), ("put", PATH), ("post", PATH + "/test")):
        assert getattr(reader, method)(route).status_code == 403
    assert auth_client.get(PATH).json()["enabled"] is False
    assert auth_client.post(PATH + "/test").status_code == 422
    assert auth_client.put(PATH, json=FORM).status_code == 200
    view = auth_client.get(PATH).json()
    assert view["has_password"] and "password" not in view and FORM["password"] not in str(view)
    raw = db_session.get(AppSetting, KEY, populate_existing=True).value_json
    assert FORM["password"] not in raw
    sealed = json.loads(raw)["password"]
    assert sealed.startswith("enc:v1:") and decrypt(sealed) == FORM["password"]
    keep = {k: v for k, v in FORM.items() if k != "password"}
    assert auth_client.put(PATH, json={**keep, "llm": False}).status_code == 200
    assert load_proxy(db_session).url_for("llm") is None
    assert urlsplit(load_proxy(db_session).url_for("updates").get_secret_value()).hostname == "proxy.example"
    for change in ({"address": "https://proxy.example:3128"}, {"address": "http://other.test"}, {"username": "other"}):
        assert auth_client.put(PATH, json={**keep, **change}).status_code == 422
    assert json.loads(db_session.get(AppSetting, KEY, populate_existing=True).value_json)["password"] == sealed
    for address in ("http://user:embedded-value@host:81", "file:///temp", "http://host/?credential=x", "http://host:70000"):
        result = auth_client.put(PATH, json={**FORM, "address": address})
        assert result.status_code == 422
        assert "embedded-value" not in result.text and FORM["password"] not in result.text
    assert auth_client.put(PATH, json={**keep, "auth": "none"}).json()["has_password"] is False
    assert load_proxy(db_session).url_for("updates").get_secret_value() == FORM["address"]
    assert not json.loads(db_session.get(AppSetting, KEY, populate_existing=True).value_json)["password"]
    monkeypatch.setattr("api.outbound_proxy.get_settings", lambda: SimpleNamespace(session_secret=""))
    assert auth_client.put(PATH, json=FORM).status_code == 422


def test_updates_use_proxy_for_full_downloads_and_delta_git(auth_client, db_session, monkeypatch):
    assert auth_client.put(PATH, json=FORM).is_success
    real_client = httpx.Client
    options = []
    def client(**kwargs):
        proxy = kwargs.pop("proxy")
        assert proxy.raw_auth == (FORM["username"].encode(), FORM["password"].encode())
        assert kwargs["trust_env"] is False
        options.append(kwargs)
        return real_client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=b"delta")), **kwargs)
    monkeypatch.setattr(httpx, "Client", client)

    class ReachedDownload(Exception):
        pass

    def stop(*args, **kwargs):
        raise ReachedDownload()

    monkeypatch.setattr(download_job, "download", stop)
    monkeypatch.setattr(refs, "download", stop)
    monkeypatch.setattr("api.modules.vm.services.trivy_reference.download_database", stop)
    monkeypatch.setattr("api.modules.vm.core.vendor_oval_archive.download_archive", stop)
    with pytest.raises(ReachedDownload):
        download_job.run_download(db_session, HANDLE)
    for name in ("kev", "trivy", "oval"):
        with pytest.raises(ReachedDownload):
            refs.run_ref_download(db_session, HANDLE, name, None, mode="full")

    def delta(archive, state, names, cache, *, http, proxies, progress):
        assert names == ["kev"] and proxies["no_proxy"] == ""
        assert proxies["http"] == proxies["https"] == load_proxy(db_session).url_for("updates").get_secret_value()
        assert http("https://feed.example/updates", {}).body == b"delta"
        raise ReachedDownload()
    monkeypatch.setattr(ref_updates, "build_update_bundle", delta)
    with pytest.raises(ReachedDownload):
        refs.run_ref_download(db_session, HANDLE, "kev", None, mode="updates")
    assert [opt["follow_redirects"] for opt in options] == [True, True, True, False, True]


def test_delta_through_proxy_keeps_not_modified_validators():
    def unchanged(request):
        assert request.headers["If-None-Match"] == '"v1"'
        return httpx.Response(304, headers={"ETag": '"v1"'})
    with httpx.Client(transport=httpx.MockTransport(unchanged)) as client:
        fetch = ref_updates.HttpClient(stream=refs._update_stream(client))
        reply = fetch("https://feed.example/test", {"If-None-Match": '"v1"'})
    assert reply.status == 304 and reply.body == b""
    assert {key.lower(): value for key, value in reply.headers.items()}["etag"] == '"v1"'


@pytest.mark.parametrize("download", [refs.download, download_job.download])
def test_download_job_hides_proxy_error_details(download, tmp_path):
    def reject(_request):
        raise httpx.ProxyError("407 " + FORM["password"])
    with httpx.Client(transport=httpx.MockTransport(reject)) as http, pytest.raises(ValueError) as failure:
        download("https://feed.example/test", tmp_path / "download", HANDLE, http)
    assert str(failure.value) == "Прокси отклонил авторизацию (HTTP 407)"


def test_external_llm_and_scanfactory_select_their_own_scope(auth_client, db_session, monkeypatch):
    assert auth_client.put(PATH, json=FORM).is_success
    llm = "/api/settings/llm"
    assert auth_client.put(llm, json={"provider": "deepseek", "api_key": "model-key", "model": "demo"}).is_success
    expected = load_proxy(db_session).url_for("llm")
    assert load_llm(db_session).to_provider().outbound_proxy == expected
    settings = load_llm(db_session)
    runtime = settings.for_task("attack_translation", data_class="public")
    assert runtime.outbound_proxy == expected
    with pytest.raises(ModelError):
        settings.for_task("attack_translation", data_class="internal")
    calls = []
    def models(*args, proxy):
        calls.append(proxy)
        return {"models": ["demo"], "embedding_models": []}
    monkeypatch.setattr(deepseek, "models", models)
    monkeypatch.setattr(openrouter, "models", models)
    for provider in ("openrouter", "deepseek"):
        assert auth_client.post(llm + "/models", json={"provider": provider}).is_success
    assert calls == [expected, expected]

    radar = "/api/radar/scanfactory/settings"
    assert auth_client.put(radar, json={"url": "https://scanner.example", "enabled": True,
        "project_id": "66bc0535-be42-4243-9515-b75f33ce5623", "api_token": "test-token"}).is_success
    assert scanfactory.connection(db_session)["proxy"] == expected
    assert auth_client.put(PATH, json={**FORM, "scanfactory": False}).is_success
    assert scanfactory.connection(db_session)["proxy"] is None
    assert load_llm(db_session).to_provider().outbound_proxy == expected
    assert auth_client.put(llm, json={"provider": "ollama", "base_url": "http://ollama:11434"}).is_success
    assert load_llm(db_session).to_provider().outbound_proxy is None


def test_test_button_reports_proxy_auth_failure_without_echo(auth_client, monkeypatch):
    assert auth_client.put(PATH, json=FORM).is_success
    class Reject:
        def __init__(self, **kwargs):
            assert kwargs["proxy"].raw_auth[0] == FORM["username"].encode()
        def __enter__(self):
            return self
        def __exit__(self, *exc):
            pass
        def head(self, url):
            assert url == "https://api.github.com/"
            raise httpx.ProxyError("407 with private upstream diagnostics " + FORM["password"])
    monkeypatch.setattr(httpx, "Client", Reject)
    result = auth_client.post(PATH + "/test")
    assert result.status_code == 502 and "407" in result.text
    assert FORM["password"] not in result.text and "upstream diagnostics" not in result.text


def test_proxy_preview_uses_draft_without_writing_or_reusing_secrets(auth_client, db_session, monkeypatch):
    import api.platform.routers.proxy as route

    old = {**FORM, "enabled": False}
    assert auth_client.put(PATH, json=old).is_success
    before = db_session.get(AppSetting, KEY, populate_existing=True).value_json
    calls = []

    class Preview:
        def __init__(self, **options):
            assert options["trust_env"] is False
            self.proxy = options["proxy"]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def head(self, url):
            assert url == "https://api.github.com/"
            calls.append((self.proxy.url.host, self.proxy.url.port, self.proxy.raw_auth))
            return httpx.Response(200)

    monkeypatch.setattr(route.httpx, "Client", Preview)
    keep = {k: v for k, v in FORM.items() if k != "password"}
    for change in ({"address": "http://other.example:3128"}, {"address": "http://proxy.example:8888"},
                   {"address": "https://proxy.example:3128"}, {"username": "other"}):
        assert auth_client.post(PATH + "/test", json={**keep, **change}).status_code == 422
    assert not calls
    assert auth_client.post(PATH + "/test", json=keep).is_success
    draft = {**FORM, "address": "https://[2001:db8::1]:8443", "password": "temporary@:#"}
    result = auth_client.post(PATH + "/test", json=draft)
    assert result.is_success and draft["password"] not in result.text
    assert calls == [("proxy.example", 3128, (b"user@test", FORM["password"].encode())),
                     ("2001:db8::1", 8443, (b"user@test", draft["password"].encode()))]
    assert db_session.get(AppSetting, KEY, populate_existing=True).value_json == before
    assert not load_proxy(db_session).enabled


def test_proxy_preview_in_server_mode_only_contacts_configured_server(auth_client, db_session, monkeypatch):
    from api.modules.vm.services import remote_settings

    target = remote_settings.RemoteSettings(mode="server", url="https://updates.example:8443",
                                              token="enc:not-for-the-proxy", use_proxy=False)
    monkeypatch.setattr(remote_settings, "load_remote_settings", lambda db: target)
    calls = []

    class Preview:
        status = 401

        def __init__(self, **options):
            assert options["trust_env"] is False
            assert options["proxy"].url.host == "proxy.example"
            assert not options.get("headers") and not options.get("auth")
            assert not options.get("follow_redirects")
            assert options.get("verify") is not False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def head(self, url):
            calls.append(url)
            return httpx.Response(self.status, headers={"WWW-Authenticate": "Bearer"})

    monkeypatch.setattr(httpx, "Client", Preview)
    response = auth_client.post(PATH + "/test", json=FORM)
    assert response.is_success and response.json()["ok"]
    assert calls == ["https://updates.example:8443/v1/catalog"]
    for status in (302, 407, 503):
        Preview.status = status
        result = auth_client.post(PATH + "/test", json=FORM)
        assert result.status_code == 502 and str(status) in result.text
        assert FORM["password"] not in result.text
    target.mode = "files"
    assert auth_client.post(PATH + "/test", json=FORM).status_code == 400
    assert len(calls) == 4
    assert db_session.get(AppSetting, KEY) is None
