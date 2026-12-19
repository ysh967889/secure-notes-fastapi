import uuid

import jwt
import pytest

from app.core import security
from app.core.ratelimit import RateLimiter
from app.db.models import AuditLog, Role, User
from tests.conftest import PASSWORD, TEST_JWT_SECRET, forge_alg_none, make_user

REGISTER = "/api/v1/auth/register"
LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"


def login(client, email, password):
    return client.post(LOGIN, data={"username": email, "password": password})


def test_register_success_returns_viewer_without_hash(client):
    r = client.post(REGISTER, json={"email": "new@vault-test.com", "password": PASSWORD})
    assert r.status_code == 201
    body = r.json()
    assert body["role"] == "viewer"
    assert body["email"] == "new@vault-test.com"
    assert "hashed_password" not in body and "password" not in body


def test_register_mass_assignment_role_ignored(client, db_session):
    r = client.post(
        REGISTER, json={"email": "evil@vault-test.com", "password": PASSWORD, "role": "admin"}
    )
    assert r.status_code == 201
    assert r.json()["role"] == "viewer"
    user = db_session.query(User).filter_by(email="evil@vault-test.com").one()
    assert user.role == Role.viewer


def test_register_duplicate_email_case_insensitive(client):
    assert (
        client.post(REGISTER, json={"email": "user@test.com", "password": PASSWORD}).status_code
        == 201
    )
    r = client.post(REGISTER, json={"email": "User@Test.com", "password": PASSWORD})
    assert r.status_code == 409


def test_register_validation_does_not_echo_password(client):
    r = client.post(REGISTER, json={"email": "short@vault-test.com", "password": "tiny"})
    assert r.status_code == 422
    assert "tiny" not in r.text


def test_register_invalid_email(client):
    assert client.post(REGISTER, json={"email": "nope", "password": PASSWORD}).status_code == 422


def test_login_success_returns_valid_jwt(client, viewer_a):
    r = login(client, viewer_a.email, viewer_a.password)
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer" and body["expires_in"] > 0
    claims = jwt.decode(
        body["access_token"],
        TEST_JWT_SECRET,
        algorithms=["HS256"],
        issuer="secure-note-vault",
    )
    assert claims["sub"] == str(viewer_a.id)
    assert claims["role"] == "viewer"
    assert {"exp", "iat", "jti", "iss"} <= claims.keys()


def test_login_email_is_case_insensitive(client, viewer_a):
    assert login(client, viewer_a.email.upper(), viewer_a.password).status_code == 200


def test_login_failures_are_identical_and_opaque(client, viewer_a):
    wrong_pw = login(client, viewer_a.email, "wrong-password-123")
    unknown = login(client, "ghost@vault-test.com", "wrong-password-123")
    assert wrong_pw.status_code == unknown.status_code == 401
    assert wrong_pw.json() == unknown.json()
    assert wrong_pw.headers["WWW-Authenticate"] == unknown.headers["WWW-Authenticate"] == "Bearer"


def test_login_inactive_user_gets_same_401(client):
    user = make_user("inactive@vault-test.com", is_active=False)
    r = login(client, user.email, user.password)
    assert r.status_code == 401
    assert r.json() == login(client, "ghost@vault-test.com", "x" * 12).json()


def test_login_oversized_password_rejected(client, viewer_a):
    assert login(client, viewer_a.email, "p" * 500).status_code == 401


def test_dummy_hash_used_when_email_unknown(client, monkeypatch):
    calls = []
    monkeypatch.setattr(security, "verify_against_dummy", lambda pw: calls.append(pw))
    r = login(client, "ghost@vault-test.com", "whatever-password")
    assert r.status_code == 401
    assert calls == ["whatever-password"]


def test_dummy_hash_not_used_when_email_known(client, viewer_a, monkeypatch):
    calls = []
    monkeypatch.setattr(security, "verify_against_dummy", lambda pw: calls.append(pw))
    login(client, viewer_a.email, "wrong-password-123")
    assert calls == []


def test_dummy_hash_is_valid_argon2():
    assert security.DUMMY_HASH.startswith("$argon2")
    assert security.verify_password("nope", security.DUMMY_HASH) is False


def test_login_rate_limit(client, viewer_a):
    client.app.state.login_limiter = RateLimiter(3, 60)
    codes = [login(client, viewer_a.email, "wrong-password-123").status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]


def test_rate_limiter_window_and_key_cap():
    limiter = RateLimiter(1, window_seconds=60, max_keys=2)
    assert limiter.allow("a") and not limiter.allow("a")
    assert limiter.allow("b")
    assert limiter.allow("c")  # exceeds max_keys -> bounded memory, no crash


def test_failed_login_is_audited(client, admin_user, auth_header):
    login(client, "ghost@vault-test.com", "wrong-password-123")
    logs = client.get("/api/v1/admin/audit-logs", headers=auth_header(admin_user)).json()
    assert any(
        entry["action"] == "auth.login_failed" and entry["status_code"] == 401 for entry in logs
    )


# ---- token validation ----------------------------------------------------------------------


def assert_401(resp):
    assert resp.status_code == 401
    assert resp.headers["WWW-Authenticate"] == "Bearer"


def test_me_valid_token(client, viewer_a, auth_header):
    r = client.get(ME, headers=auth_header(viewer_a))
    assert r.status_code == 200
    assert r.json()["email"] == viewer_a.email


def test_me_missing_token(client):
    assert_401(client.get(ME))


def test_me_malformed_header(client, viewer_a):
    assert_401(client.get(ME, headers={"Authorization": "Basic abc123"}))
    assert_401(client.get(ME, headers={"Authorization": "Bearer"}))


def test_me_garbage_token(client):
    assert_401(client.get(ME, headers={"Authorization": "Bearer not.a.jwt"}))


def test_me_expired_token(client, viewer_a, token_factory):
    token = token_factory(viewer_a.id, expires_in=-60)
    assert_401(client.get(ME, headers={"Authorization": f"Bearer {token}"}))


def test_me_wrong_signature(client, viewer_a, token_factory):
    token = token_factory(viewer_a.id, secret="a-completely-different-secret-value-1234")
    assert_401(client.get(ME, headers={"Authorization": f"Bearer {token}"}))


def test_me_wrong_issuer(client, viewer_a, token_factory):
    token = token_factory(viewer_a.id, issuer="someone-else")
    assert_401(client.get(ME, headers={"Authorization": f"Bearer {token}"}))


def test_me_alg_none_forged_token(client, admin_user):
    assert_401(client.get(ME, headers={"Authorization": f"Bearer {forge_alg_none(admin_user.id)}"}))


def test_me_token_missing_required_claim(client, viewer_a):
    token = jwt.encode({"sub": str(viewer_a.id)}, TEST_JWT_SECRET, algorithm="HS256")
    assert_401(client.get(ME, headers={"Authorization": f"Bearer {token}"}))


def test_me_non_uuid_subject(client, token_factory):
    token = token_factory("not-a-uuid")
    assert_401(client.get(ME, headers={"Authorization": f"Bearer {token}"}))


def test_me_unknown_user(client, token_factory):
    token = token_factory(uuid.uuid4())
    assert_401(client.get(ME, headers={"Authorization": f"Bearer {token}"}))


def test_me_inactive_user_rejected(client, db_session, viewer_a, auth_header):
    headers = auth_header(viewer_a)
    assert client.get(ME, headers=headers).status_code == 200
    user = db_session.get(User, viewer_a.id)
    user.is_active = False
    db_session.commit()
    assert_401(client.get(ME, headers=headers))


def test_token_role_claim_is_not_trusted(client, viewer_a, token_factory):
    """A viewer holding a token that CLAIMS role=admin still gets 403 (DB role wins)."""
    token = token_factory(viewer_a.id, role="admin")
    r = client.get("/api/v1/admin/users", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_register_login_audit_actions(client, db_session):
    client.post(REGISTER, json={"email": "aud@vault-test.com", "password": PASSWORD})
    login(client, "aud@vault-test.com", PASSWORD)
    actions = {a.action for a in db_session.query(AuditLog).all()}
    assert {"auth.register", "auth.login"} <= actions


@pytest.mark.parametrize("path", [REGISTER, LOGIN])
def test_auth_get_not_allowed(client, path):
    assert client.get(path).status_code == 405
