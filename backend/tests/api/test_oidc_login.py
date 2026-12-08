"""Вход через провайдера: автозаведение, членство в группах из OIDC, отказы без сессии."""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from api.db.models import AccessGroup, AccessMembership, AppUser, AuditEvent, OidcLoginState
from api.main import app
from tests.api.fake_oidc import FakeProvider


def _start(client: TestClient) -> dict[str, str]:
    response = client.get("/api/auth/oidc/start", follow_redirects=False)
    assert response.status_code == 302, response.text
    query = parse_qs(urlparse(response.headers["location"]).query)
    return {k: v[0] for k, v in query.items()}


def _login(
    client: TestClient, fam: FakeProvider, sub: str, login: str, groups: list[str], **kw: Any
) -> Any:
    params = _start(client)
    code = fam.issue_code(
        sub,
        login,
        kw.get("name", login.title()),
        groups,
        nonce=kw.get("nonce", params["nonce"]),
        groups_in_id_token=kw.get("in_id_token", True),
        code_challenge=params["code_challenge"],
        id_token_claims=kw.get("id_token_claims"),
        userinfo_claims=kw.get("userinfo_claims"),
    )
    return client.get(
        "/api/auth/oidc/callback",
        params={"code": code, "state": params["state"]},
        follow_redirects=False,
    )


def _me(fam: FakeProvider, sub: str, login: str, groups: list[str], **kw: Any) -> dict[str, Any]:
    """Вход новым браузером и его `/api/auth/me`: права и группы после пересчёта членства."""
    fresh = TestClient(app)
    response = _login(fresh, fam, sub, login, groups, **kw)
    assert response.status_code == 302 and response.headers["location"] == "/", response.headers
    me: dict[str, Any] = fresh.get("/api/auth/me").json()
    return me


def _groups(me: dict[str, Any]) -> list[tuple[str, str]]:
    return sorted((g["name"], g["source"]) for g in me["groups"])


def _add_to_local_group(db: Any, login: str, group: str) -> None:
    db.expire_all()
    user = db.query(AppUser).filter_by(login=login).one()
    db.add(AccessMembership(user_id=user.id, group_id=db.query(AccessGroup).filter_by(name=group).one().id))
    db.commit()


def test_status_is_public_and_reflects_settings(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    assert client.get("/api/auth/oidc/status").json() == {"enabled": True, "display_name": "FAM"}


def test_start_is_404_when_disabled(client: TestClient, fam: FakeProvider) -> None:
    assert client.get("/api/auth/oidc/start", follow_redirects=False).status_code == 404


def test_start_redirects_with_pkce_and_stores_state(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    params = _start(client)
    assert params["response_type"] == "code" and params["code_challenge_method"] == "S256"
    assert params["redirect_uri"] == "https://testserver/api/auth/oidc/callback"
    assert db_session.get(OidcLoginState, params["state"]) is not None


def test_first_login_creates_user_in_the_matching_oidc_group(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    me = _me(oidc_enabled, "sub-1", "ann", ["stools-analysts", "other"])
    assert (me["login"], me["display_name"], me["theme"], me["auth_source"]) == ("ann", "Ann", "dark", "oidc")
    assert _groups(me) == [("stools-analysts", "oidc")]
    assert me["access"]["siem"] == "write" and me["access"]["platform"] == "deny"
    db_session.expire_all()
    user = db_session.query(AppUser).filter_by(login="ann").one()
    assert user.oidc_subject == "sub-1" and user.password_hash is None
    #: Успешный вход попадает в журнал, но код авторизации и state — нет.
    last = db_session.query(AuditEvent).order_by(AuditEvent.id.desc()).first()
    assert last.path == "/api/auth/oidc/callback" and last.login == "ann"
    assert "code=" not in (last.summary or "") and "state=" not in (last.summary or "")


def test_oidc_membership_is_recomputed_each_login(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    me = _me(oidc_enabled, "sub-1", "ann", ["stools-auditors", "stools-admins"])
    assert _groups(me) == [("stools-admins", "oidc"), ("stools-auditors", "oidc")]
    assert me["access"]["platform"] == "admin"
    me = _me(oidc_enabled, "sub-1", "ann", ["stools-auditors"])
    assert _groups(me) == [("stools-auditors", "oidc")]
    assert (me["access"]["platform"], me["access"]["siem"]) == ("deny", "read")


def test_local_groups_survive_oidc_login(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    """Локальные группы OIDC-пользователю назначает администратор STools — вход их не трогает,
    и одних локальных групп хватает, чтобы войти."""
    _me(oidc_enabled, "sub-1", "ann", ["stools-auditors"])
    _add_to_local_group(db_session, "ann", "Аналитики")
    me = _me(oidc_enabled, "sub-1", "ann", ["stools-admins"])
    assert _groups(me) == [("stools-admins", "oidc"), ("Аналитики", "local")]
    me = _me(oidc_enabled, "sub-1", "ann", ["unrelated"])
    assert _groups(me) == [("Аналитики", "local")]
    assert me["access"]["siem"] == "write"


def test_existing_user_without_any_group_is_refused_but_kept(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    _me(
        oidc_enabled, "sub-1", "ann", ["stools-analysts"],
        id_token_claims={"email": "ann@example.test", "email_verified": True},
    )
    user = db_session.query(AppUser).filter_by(login="ann").one()
    assert user.email == "ann@example.test"
    fresh = TestClient(app)
    response = _login(fresh, oidc_enabled, "sub-1", "ann", ["unrelated"], in_id_token=False)
    assert response.headers["location"] == "/login?error=oidc_no_role"
    assert "stools_session" not in fresh.cookies
    assert sum(path.endswith("/userinfo") for path in oidc_enabled.calls) == 1
    db_session.refresh(user)
    assert user.email is None
    #: Пересчёт сохраняется и при отказе: членство от прежнего входа не дало бы прав
    #: уже открытым сессиям этого человека.
    assert db_session.query(AccessMembership).filter_by(user_id=user.id).count() == 0


def test_last_admin_losing_the_group_logs_in_without_platform_rights(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any, test_user: AppUser
) -> None:
    """Пересчёт при входе не держит последнего администратора (владелец, 19.10): убрали группу
    в каталоге — человек больше не администратор, даже если других не осталось."""
    _me(oidc_enabled, "sub-1", "ann", ["stools-admins"])
    db_session.query(AccessMembership).filter_by(user_id=test_user.id).delete()
    db_session.commit()
    me = _me(oidc_enabled, "sub-1", "ann", ["stools-auditors"])
    assert me["access"]["platform"] == "deny"


def test_no_mapped_group_is_refused_without_creating_user(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    fresh = TestClient(app)
    response = _login(fresh, oidc_enabled, "sub-9", "bob", ["unrelated"])
    assert response.headers["location"] == "/login?error=oidc_no_role"
    assert "stools_session" not in fresh.cookies
    assert db_session.query(AppUser).filter_by(login="bob").one_or_none() is None
    db_session.expire_all()
    last = db_session.query(AuditEvent).order_by(AuditEvent.id.desc()).first()
    assert last.path == "/api/auth/oidc/callback"
    assert last.login == "bob" and last.summary == "oidc_no_role"


def test_renamed_login_keeps_the_same_account(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    _login(TestClient(app), oidc_enabled, "sub-1", "ann", ["stools-analysts"])
    _login(TestClient(app), oidc_enabled, "sub-1", "anna", ["stools-analysts"])
    db_session.expire_all()
    assert db_session.query(AppUser).filter(AppUser.oidc_subject == "sub-1").count() == 1
    assert db_session.query(AppUser).filter_by(login="anna").one().oidc_subject == "sub-1"


def test_local_login_collision_is_refused(
    client: TestClient, oidc_enabled: FakeProvider, make_user: Any, db_session: Any
) -> None:
    local = make_user("ann", "analyst")
    response = _login(
        TestClient(app), oidc_enabled, "sub-1", "ann", ["stools-analysts"],
        id_token_claims={"email": "ann@example.test", "email_verified": True},
    )
    assert response.headers["location"] == "/login?error=oidc_login_taken"
    db_session.refresh(local)
    assert local.auth_source == "local"
    assert local.oidc_subject is None
    assert local.email is None
    assert db_session.query(AppUser).filter_by(oidc_subject="sub-1").one_or_none() is None


def test_verified_oidc_email_is_saved_and_refreshed_for_the_same_subject(
    oidc_enabled: FakeProvider, db_session: Any
) -> None:
    groups = ["stools-analysts"]
    first = _me(
        oidc_enabled, "sub-1", "ann", groups,
        id_token_claims={"email": "Ann+oncall@Example.test", "email_verified": True},
    )
    user = db_session.query(AppUser).filter_by(oidc_subject="sub-1").one()
    assert user.email == "Ann+oncall@Example.test"

    second = _me(
        oidc_enabled, "sub-1", "anna", groups,
        id_token_claims={"email": "anna@example.test", "email_verified": True},
    )
    db_session.refresh(user)
    assert user.email == "anna@example.test"
    assert user.login == second["login"] == "anna"
    assert first["login"] == "ann"
    assert _groups(second) == _groups(first) == [("stools-analysts", "oidc")]
    assert not any(path.endswith("/userinfo") for path in oidc_enabled.calls)


@pytest.mark.parametrize("email", ['"ann,ops"@example.test', "ann@[192.0.2.1]", "ann@[IPv6:2001:db8::1]"])
def test_oidc_email_accepts_quoted_local_parts_and_domain_literals(
    oidc_enabled: FakeProvider, db_session: Any, email: str
) -> None:
    _me(
        oidc_enabled, "sub-1", "ann", ["stools-analysts"],
        id_token_claims={"email": email, "email_verified": True},
    )
    assert db_session.query(AppUser).filter_by(oidc_subject="sub-1").one().email == email


@pytest.mark.parametrize(
    "claims",
    [
        pytest.param({}, id="both-missing"),
        pytest.param({"email_verified": True}, id="email-missing"),
        pytest.param({"email": "ann@example.test"}, id="verification-missing"),
        pytest.param({"email": "ann@example.test", "email_verified": False}, id="unverified"),
        pytest.param({"email": "ann@example.test", "email_verified": "true"}, id="string-verification"),
        pytest.param({"email": "ann@example.test", "email_verified": 1}, id="numeric-verification"),
        pytest.param({"email": ["ann@example.test"], "email_verified": True}, id="non-string-email"),
        pytest.param({"email": "ann@@example.test", "email_verified": True}, id="malformed"),
        pytest.param({"email": "ann..smith@example.test", "email_verified": True}, id="empty-local-atom"),
        pytest.param({"email": "ann@-example.test", "email_verified": True}, id="malformed-domain"),
        pytest.param({"email": "Ann <ann@example.test>", "email_verified": True}, id="display-name"),
        pytest.param({"email": "ann@", "email_verified": True}, id="missing-domain"),
        pytest.param({"email": "ann@[]", "email_verified": True}, id="empty-literal"),
        pytest.param({"email": "ann\x7f@example.test", "email_verified": True}, id="control-character"),
        pytest.param(
            {"email": "ann@example.test,other@example.test", "email_verified": True},
            id="multiple-addresses",
        ),
        pytest.param(
            {"email": "ann@example.test\r\nBcc: other@example.test", "email_verified": True},
            id="header-injection",
        ),
        pytest.param(
            {"email": ("a" * 65) + "@example.test", "email_verified": True}, id="oversize-local"
        ),
        pytest.param(
            {"email": "ann@" + ".".join(["a" * 63] * 4), "email_verified": True}, id="oversize-email"
        ),
    ],
)
def test_oidc_email_is_cleared_if_profile_no_longer_verifies_it(
    oidc_enabled: FakeProvider, db_session: Any, claims: dict[str, Any]
) -> None:
    groups = ["stools-analysts"]
    _me(
        oidc_enabled, "sub-1", "ann", groups,
        id_token_claims={"email": "ann@example.test", "email_verified": True},
    )
    user = db_session.query(AppUser).filter_by(oidc_subject="sub-1").one()
    assert user.email == "ann@example.test"

    _me(oidc_enabled, "sub-1", "ann", groups, id_token_claims=claims)
    db_session.refresh(user)
    assert user.email is None


def test_rejected_id_token_does_not_change_oidc_email(
    oidc_enabled: FakeProvider, db_session: Any
) -> None:
    groups = ["stools-analysts"]
    _me(
        oidc_enabled, "sub-1", "ann", groups,
        id_token_claims={"email": "ann@example.test", "email_verified": True},
    )
    fresh = TestClient(app)
    response = _login(
        fresh, oidc_enabled, "sub-1", "ann", groups, nonce="wrong-nonce",
        id_token_claims={"email": "other@example.test", "email_verified": True},
    )
    assert response.headers["location"] == "/login?error=oidc_token"
    assert "stools_session" not in fresh.cookies
    assert db_session.query(AppUser).filter_by(oidc_subject="sub-1").one().email == "ann@example.test"


@pytest.mark.parametrize("groups_in_id_token", [True, False], ids=["email-only", "email-and-groups"])
def test_verified_email_from_userinfo_is_saved_with_one_request(
    oidc_enabled: FakeProvider, db_session: Any, groups_in_id_token: bool
) -> None:
    me = _me(
        oidc_enabled, "sub-1", "ann", ["stools-analysts"], in_id_token=groups_in_id_token,
        id_token_claims={"email": "unverified@example.test"},
        userinfo_claims={
            "email": "ann@example.test", "email_verified": True,
            "preferred_username": "other", "name": "Other",
            "groups": ["stools-admins"] if groups_in_id_token else ["stools-analysts"],
        },
    )
    assert me["login"] == "ann"
    assert me["display_name"] == "Ann"
    assert _groups(me) == [("stools-analysts", "oidc")]
    assert db_session.query(AppUser).filter_by(oidc_subject="sub-1").one().email == "ann@example.test"
    assert sum(path.endswith("/userinfo") for path in oidc_enabled.calls) == 1


@pytest.mark.parametrize("verified", [True, False], ids=["verified", "explicitly-unverified"])
def test_complete_id_token_email_pair_takes_precedence_over_userinfo(
    oidc_enabled: FakeProvider, db_session: Any, verified: bool
) -> None:
    _me(
        oidc_enabled, "sub-1", "ann", ["stools-analysts"], in_id_token=False,
        id_token_claims={"email": "token@example.test", "email_verified": verified},
        userinfo_claims={"email": "userinfo@example.test", "email_verified": True},
    )
    user = db_session.query(AppUser).filter_by(oidc_subject="sub-1").one()
    assert user.email == ("token@example.test" if verified else None)
    assert sum(path.endswith("/userinfo") for path in oidc_enabled.calls) == 1


@pytest.mark.parametrize(
    ("token_claims", "userinfo_claims"),
    [
        ({"email": "token@example.test"}, {"email_verified": True}),
        ({"email_verified": True}, {"email": "userinfo@example.test"}),
        ({}, {"email": "userinfo@example.test", "email_verified": 1}),
    ],
    ids=["token-email", "token-verification", "non-boolean-userinfo-verification"],
)
def test_email_claims_must_coexist_in_the_same_source(
    oidc_enabled: FakeProvider, db_session: Any, token_claims: dict[str, Any], userinfo_claims: dict[str, Any]
) -> None:
    _me(
        oidc_enabled, "sub-1", "ann", ["stools-analysts"],
        id_token_claims=token_claims, userinfo_claims=userinfo_claims,
    )
    assert db_session.query(AppUser).filter_by(oidc_subject="sub-1").one().email is None
    assert sum(path.endswith("/userinfo") for path in oidc_enabled.calls) == 1


@pytest.mark.parametrize("userinfo_sub", ["other", 123, None], ids=["mismatch", "non-string", "missing"])
def test_optional_userinfo_email_requires_an_exact_string_subject(
    oidc_enabled: FakeProvider, db_session: Any, userinfo_sub: Any
) -> None:
    me = _me(
        oidc_enabled, "123", "ann", ["stools-analysts"],
        userinfo_claims={"sub": userinfo_sub, "email": "ann@example.test", "email_verified": True},
    )
    assert _groups(me) == [("stools-analysts", "oidc")]
    assert db_session.query(AppUser).filter_by(oidc_subject="123").one().email is None
    assert sum(path.endswith("/userinfo") for path in oidc_enabled.calls) == 1


@pytest.mark.parametrize("groups_in_id_token", [True, False], ids=["optional", "required"])
@pytest.mark.parametrize("failure", ["network", "invalid-url"])
def test_userinfo_failure_is_fatal_only_when_needed_for_groups(
    oidc_enabled: FakeProvider, db_session: Any, groups_in_id_token: bool, failure: str
) -> None:
    if failure == "invalid-url":
        oidc_enabled.userinfo_endpoint = "https://fam.test:not-a-port/userinfo"
    groups = ["stools-analysts"]
    _me(
        oidc_enabled, "sub-1", "ann", groups,
        id_token_claims={"email": "previous@example.test", "email_verified": True},
    )
    user = db_session.query(AppUser).filter_by(oidc_subject="sub-1").one()
    assert user.email == "previous@example.test"

    oidc_enabled.userinfo_down = failure == "network"
    fresh = TestClient(app)
    response = _login(fresh, oidc_enabled, "sub-1", "ann", groups, in_id_token=groups_in_id_token)
    assert response.status_code == 302
    db_session.refresh(user)
    if groups_in_id_token:
        assert response.headers["location"] == "/"
        assert "stools_session" in fresh.cookies
        assert user.email is None
    else:
        assert response.headers["location"] == "/login?error=oidc_token"
        assert "stools_session" not in fresh.cookies
        assert user.email == "previous@example.test"
    expected_requests = 1 if failure == "network" else 0
    assert sum(path.endswith("/userinfo") for path in oidc_enabled.calls) == expected_requests


def test_blocked_user_is_refused(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    _login(TestClient(app), oidc_enabled, "sub-1", "ann", ["stools-analysts"])
    db_session.expire_all()
    user = db_session.query(AppUser).filter_by(login="ann").one()
    user.is_active = False
    db_session.commit()
    response = _login(TestClient(app), oidc_enabled, "sub-1", "ann", ["stools-analysts"])
    assert response.headers["location"] == "/login?error=blocked"


def test_groups_from_userinfo_when_absent_in_id_token(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    me = _me(oidc_enabled, "sub-1", "ann", ["stools-analysts"], in_id_token=False)
    assert _groups(me) == [("stools-analysts", "oidc")]
    assert any(path.endswith("/userinfo") for path in oidc_enabled.calls)


def test_empty_groups_in_id_token_do_not_ask_userinfo(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    """Пустой список групп — это ответ «групп нет», а не «их тут не отдают»:
    второй раз спрашивать провайдера незачем."""
    fresh = TestClient(app)
    response = _login(
        fresh, oidc_enabled, "sub-1", "ann", [],
        id_token_claims={"email": "ann@example.test", "email_verified": True},
    )
    assert response.headers["location"] == "/login?error=oidc_no_role"
    assert not any(path.endswith("/userinfo") for path in oidc_enabled.calls)


def test_userinfo_with_another_sub_is_refused(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    """userinfo про другого человека решал бы права этого — вход отклоняется."""
    fresh = TestClient(app)
    params = _start(fresh)
    code = oidc_enabled.issue_code(
        "sub-1", "ann", "Ann", ["stools-admins"],
        nonce=params["nonce"], groups_in_id_token=False,
        code_challenge=params["code_challenge"], userinfo_sub="sub-чужой",
    )
    response = fresh.get(
        "/api/auth/oidc/callback",
        params={"code": code, "state": params["state"]},
        follow_redirects=False,
    )
    assert response.headers["location"] == "/login?error=oidc_token"
    assert "stools_session" not in fresh.cookies


def test_oversized_jwks_is_refused(client: TestClient, oidc_enabled: FakeProvider) -> None:
    """Ответ провайдера длиной в мегабайты не разбирается вовсе."""
    oidc_enabled.oversized.add("certs")
    response = _login(TestClient(app), oidc_enabled, "sub-1", "ann", ["stools-analysts"])
    assert response.headers["location"] == "/login?error=oidc_unavailable"


def test_bad_state_expired_state_and_provider_error(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    fresh = TestClient(app)
    bad = fresh.get(
        "/api/auth/oidc/callback", params={"code": "x", "state": "nope"}, follow_redirects=False
    )
    assert bad.headers["location"] == "/login?error=oidc_state"
    params = _start(fresh)
    row = db_session.get(OidcLoginState, params["state"])
    row.created_at = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=11)
    db_session.commit()
    expired = fresh.get(
        "/api/auth/oidc/callback",
        params={"code": "x", "state": params["state"]},
        follow_redirects=False,
    )
    assert expired.headers["location"] == "/login?error=oidc_state"
    params = _start(fresh)
    denied = fresh.get(
        "/api/auth/oidc/callback",
        params={"error": "access_denied", "state": params["state"]},
        follow_redirects=False,
    )
    assert denied.headers["location"] == "/login?error=oidc_denied"
    params = _start(fresh)
    refused = fresh.get(
        "/api/auth/oidc/callback",
        params={"code": "no-such", "state": params["state"]},
        follow_redirects=False,
    )
    assert refused.headers["location"] == "/login?error=oidc_token"
    assert "stools_session" not in fresh.cookies


def test_wrong_code_verifier_is_rejected(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    """PKCE проверяется по-настоящему: с чужим verifier обмен не проходит."""
    fresh = TestClient(app)
    params = _start(fresh)
    db_session.expire_all()
    row = db_session.get(OidcLoginState, params["state"])
    row.code_verifier = "подменённый-verifier"
    db_session.commit()
    code = oidc_enabled.issue_code(
        "sub-1", "ann", "Ann", ["stools-analysts"],
        nonce=params["nonce"], code_challenge=params["code_challenge"],
    )
    response = fresh.get(
        "/api/auth/oidc/callback",
        params={"code": code, "state": params["state"]},
        follow_redirects=False,
    )
    assert response.headers["location"] == "/login?error=oidc_token"
    assert "stools_session" not in fresh.cookies


def test_callback_without_the_state_cookie_is_refused(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    """state привязан к браузеру: без своей cookie callback не принимается,
    даже если state в базе живой (чужой браузер, подсунутая ссылка)."""
    browser = TestClient(app)
    params = _start(browser)
    code = oidc_enabled.issue_code(
        "sub-1", "ann", "Ann", ["stools-analysts"],
        nonce=params["nonce"], code_challenge=params["code_challenge"],
    )
    stranger = TestClient(app)
    response = stranger.get(
        "/api/auth/oidc/callback",
        params={"code": code, "state": params["state"]},
        follow_redirects=False,
    )
    assert response.headers["location"] == "/login?error=oidc_state"
    assert "stools_session" not in stranger.cookies


def test_callback_with_a_mismatching_state_cookie_is_refused(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    browser = TestClient(app)
    params = _start(browser)
    assert browser.cookies["stools_oidc_state"] == params["state"]
    stranger = TestClient(app)
    stranger.cookies.set("stools_oidc_state", "not-the-right-state")
    response = stranger.get(
        "/api/auth/oidc/callback",
        params={"code": "x", "state": params["state"]},
        follow_redirects=False,
    )
    assert response.headers["location"] == "/login?error=oidc_state"
    #: state приходит снаружи и бывает каким угодно — сравнение не должно
    #: спотыкаться о не-ASCII (compare_digest на таких строках падает).
    weird = stranger.get(
        "/api/auth/oidc/callback",
        params={"code": "x", "state": "чужое-состояние"},
        follow_redirects=False,
    )
    assert weird.headers["location"] == "/login?error=oidc_state"


def test_callback_when_disabled_is_404_without_code_in_the_journal(
    client: TestClient, fam: FakeProvider, db_session: Any
) -> None:
    """Выключенный OIDC отвечает 404, но запрос всё равно проходит журнал —
    строка запроса с кодом авторизации туда попасть не должна."""
    response = client.get(
        "/api/auth/oidc/callback",
        params={"code": "секретный-код", "state": "s"},
        follow_redirects=False,
    )
    assert response.status_code == 404
    db_session.expire_all()
    last = db_session.query(AuditEvent).order_by(AuditEvent.id.desc()).first()
    assert last.path == "/api/auth/oidc/callback" and last.status == 404
    assert not last.summary


def test_provider_down_at_start(client: TestClient, oidc_enabled: FakeProvider) -> None:
    from api.oidc import provider

    provider.invalidate_cache()
    oidc_enabled.down = True
    response = client.get("/api/auth/oidc/start", follow_redirects=False)
    assert response.headers["location"] == "/login?error=oidc_unavailable"


def test_oidc_user_cannot_use_the_password_form(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    _login(TestClient(app), oidc_enabled, "sub-1", "ann", ["stools-analysts"])
    response = client.post("/api/auth/login", json={"login": "ann", "password": "anything"})
    assert response.status_code == 401


def test_oidc_user_cannot_change_the_password(
    client: TestClient, oidc_enabled: FakeProvider
) -> None:
    """Пароля у учётки провайдера нет: форма смены отвечает отказом, а не 400."""
    fresh = TestClient(app)
    _login(fresh, oidc_enabled, "sub-1", "ann", ["stools-analysts"])
    response = fresh.post("/api/auth/password", json={"current": "x", "new": "y" * 8})
    assert response.status_code == 409
    assert "провайдер" in response.json()["detail"]


def test_successful_start_is_not_written_to_the_journal(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any
) -> None:
    """Начатый вход — не действие: журнал не должен пухнуть от редиректов
    к провайдеру. Отказ — другое дело, у него есть сводка."""
    before = db_session.query(AuditEvent).count()
    _start(client)
    db_session.expire_all()
    assert db_session.query(AuditEvent).count() == before

    from api.oidc import provider

    provider.invalidate_cache()
    oidc_enabled.down = True
    refused = client.get("/api/auth/oidc/start", follow_redirects=False)
    assert refused.headers["location"] == "/login?error=oidc_unavailable"
    db_session.expire_all()
    last = db_session.query(AuditEvent).order_by(AuditEvent.id.desc()).first()
    assert last.path == "/api/auth/oidc/start" and last.summary == "oidc_unavailable"


def test_state_table_is_capped(
    client: TestClient, oidc_enabled: FakeProvider, db_session: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Брошенные попытки входа моложе десяти минут тоже не копятся без конца."""
    from api.oidc import login as oidc_login

    monkeypatch.setattr(oidc_login, "STATE_MAX", 3)
    states = [_start(client)["state"] for _ in range(5)]
    db_session.expire_all()
    kept = {row.state for row in db_session.query(OidcLoginState).all()}
    assert len(kept) <= 3
    assert states[-1] in kept and states[0] not in kept


def test_legacy_plaintext_client_secret_still_logs_in_and_is_reencrypted(
    client: TestClient, oidc_enabled: FakeProvider, auth_client: TestClient
) -> None:
    """Секрет, сохранённый до шифрования, продолжает работать и шифруется
    при следующем сохранении настроек."""
    import json

    from api.db.base import get_sessionmaker
    from api.db.models import AppSetting

    with get_sessionmaker()() as db:
        row = db.get(AppSetting, "oidc")
        value = json.loads(row.value_json)
        value["client_secret"] = oidc_enabled.client_secret
        row.value_json = json.dumps(value)
        db.commit()

    fresh = TestClient(app)
    response = _login(fresh, oidc_enabled, "sub-9", "zoe", ["stools-analysts"])
    assert response.status_code == 302 and response.headers["location"] == "/"

    body = {k: v for k, v in auth_client.get("/api/settings/oidc").json().items() if k not in ("has_secret", "redirect_uri")}
    assert auth_client.put("/api/settings/oidc", json=body).status_code == 204
    with get_sessionmaker()() as db:
        stored = json.loads(db.get(AppSetting, "oidc").value_json)["client_secret"]
    assert stored.startswith("enc:v1:")
    again = TestClient(app)
    assert _login(again, oidc_enabled, "sub-9", "zoe", ["stools-analysts"]).status_code == 302
    assert again.get("/api/auth/me").status_code == 200


def test_provider_refusal_reason_is_logged(
    client: TestClient, oidc_enabled: FakeProvider, caplog: pytest.LogCaptureFixture
) -> None:
    """Человек видит общий текст, а в логе API — какая проверка не прошла."""
    fresh = TestClient(app)
    params = _start(fresh)
    code = oidc_enabled.issue_code(
        "sub-1", "ann", "Ann", ["stools-admins"],
        nonce=params["nonce"], groups_in_id_token=False,
        code_challenge=params["code_challenge"], userinfo_sub="sub-чужой",
    )
    with caplog.at_level(logging.WARNING, logger="stools.oidc"):
        fresh.get("/api/auth/oidc/callback", params={"code": code, "state": params["state"]}, follow_redirects=False)
    messages = [r.getMessage() for r in caplog.records if r.name == "stools.oidc"]
    assert any("oidc_token" in m and "userinfo вернул другой sub" in m for m in messages)


def test_no_role_refusal_logs_received_groups(
    client: TestClient, oidc_enabled: FakeProvider, caplog: pytest.LogCaptureFixture
) -> None:
    fresh = TestClient(app)
    with caplog.at_level(logging.WARNING, logger="stools.oidc"):
        _login(fresh, oidc_enabled, "sub-9", "bob", ["unrelated", "other"])
    messages = [r.getMessage() for r in caplog.records if r.name == "stools.oidc"]
    assert any("oidc_no_role" in m and "bob" in m and "unrelated" in m and "other" in m for m in messages)
