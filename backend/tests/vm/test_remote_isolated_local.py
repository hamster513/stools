"""Opt-in integration with a local disposable compose mirror and two test keys."""
import os
from pathlib import Path

import pytest


@pytest.mark.skipif(not os.getenv("STOOLS_TEST_MIRROR"), reason="requires isolated mirror")
@pytest.mark.parametrize("client_no", [0, 1])
def test_local_mirror_two_installations(auth_client, db_session, client_no, monkeypatch):
    import httpx
    from sqlalchemy import func, select

    from api import collector_routes
    from api.modules.vm.models import VmRefState
    from api.modules.vm.services.trends.sync import start_trend_sync
    from api.modules.vm.trend_models import VmTrendIngestState, VmTrendPublication
    from api.settings import get_settings
    from tests.vm.test_remote_import import _download

    root = Path(os.environ["STOOLS_TEST_MIRROR"])
    monkeypatch.setattr(get_settings(), 'session_secret', os.urandom(24).hex())
    monkeypatch.setattr(collector_routes, 'spawn', lambda fn: fn())
    token = (root / "tokens").read_text().splitlines()[client_no]
    seen = []
    real = httpx.HTTPTransport.handle_request
    def allowed(self, request):
        if request.url.host != "127.0.0.1" or request.url.port != 18743:
            raise RuntimeError("unexpected outbound request")
        seen.append(request.url.path)
        return real(self, request)
    monkeypatch.setattr(httpx.HTTPTransport, 'handle_request', allowed)
    cfg = {"mode": "server", "url": "https://127.0.0.1:18743", "token": token,
           "public_key": (root / "public/signing.pem").read_text(),
           "ca_pem": (root / "public/delivery-ca.pem").read_text()}
    url = "/api/settings/updates"
    wrong = (root / "public/admin-ca.pem").read_text()
    assert auth_client.post(url + "/test", json={**cfg, "ca_pem": wrong}).status_code == 422
    r = auth_client.put(url, json=cfg)
    assert r.status_code == 200 and token not in r.text
    _download(auth_client, "kev")
    job = start_trend_sync(db_session, "tester", lambda fn: fn())
    result = auth_client.get(f"/api/vm/jobs/{job}").json()
    assert result["status"] == "done", result["error"]
    db_session.expire_all()
    count = db_session.get(VmRefState, "kev").records
    cursor = db_session.get(VmTrendIngestState, 1).cursor
    published = db_session.scalar(select(func.count()).select_from(VmTrendPublication))
    assert count > 100 and cursor > 0
    if os.getenv("STOOLS_TEST_REQUIRE_NEWS"):
        assert published > 0
    print("Stored news", published)
    task = next(t for t in auth_client.get("/api/settings/sync-tasks").json()["items"] if t["key"] == "vm/ref_kev/0")
    assert task["update"]["local"] == task["update"]["available"]
    assert set(auth_client.get(url).json()["applied"]) >= {"kev", "trends"}
    _download(auth_client, "kev")
    start_trend_sync(db_session, "tester", lambda fn: fn())
    assert len([p for p in seen if p.startswith("/v1/packages/")]) == 2
    print("CISA KEV", count, "trends cursor", cursor, "client", client_no + 1)
