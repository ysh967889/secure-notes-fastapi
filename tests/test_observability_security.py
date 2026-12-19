import re

from fastapi.testclient import TestClient

from app.db.session import get_db
from app.main import create_app


class BrokenSession:
    def execute(self, *_a, **_k):
        raise RuntimeError("database down")


def test_live(client):
    r = client.get("/live")
    assert r.status_code == 200 and r.json() == {"status": "alive"}


def test_health_ok(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "database": "connected"}


def test_health_503_when_db_fails():
    app = create_app()
    app.dependency_overrides[get_db] = lambda: BrokenSession()
    r = TestClient(app).get("/health")
    assert r.status_code == 503
    assert r.json()["database"] == "unreachable"
    assert "database down" not in r.text  # no internal error leakage


def test_metrics_exposed_without_pii(client, viewer_a, auth_header, create_note):
    note = create_note(viewer_a, "super secret note title")
    client.get(f"/api/v1/notes/{note['id']}", headers=auth_header(viewer_a))
    token_headers = auth_header(viewer_a)
    client.get("/api/v1/auth/me")  # 401 -> auth failure counter
    client.post(
        "/api/v1/auth/login", data={"username": viewer_a.email, "password": "nope-nope-nope"}
    )

    r = client.get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    text = r.text
    assert "http_requests_total" in text
    assert "http_request_duration_seconds_bucket" in text
    assert 'auth_failures_total{reason="missing_token"}' in text
    assert 'auth_failures_total{reason="bad_credentials"}' in text
    # route TEMPLATE only -> no IDs, bounded cardinality
    assert 'route="/api/v1/notes/{note_id}"' in text
    assert note["id"] not in text
    # no PII / secrets / content
    assert viewer_a.email not in text
    assert "super secret note title" not in text
    assert token_headers["Authorization"].split()[1] not in text
    assert "Bearer" not in text


def test_metrics_unmatched_routes_collapse_to_one_label(client):
    for i in range(3):
        client.get(f"/random-path-{i}")
    text = client.get("/metrics").text
    assert 'route="unmatched"' in text
    assert "random-path" not in text


def test_security_headers_everywhere(client):
    for path in ["/live", "/health", "/api/v1/auth/me", "/does-not-exist"]:
        r = client.get(path)
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_no_store_on_auth_responses_only(client, viewer_a):
    assert client.get("/api/v1/auth/me").headers["cache-control"] == "no-store"
    login = client.post(
        "/api/v1/auth/login", data={"username": viewer_a.email, "password": viewer_a.password}
    )
    assert login.headers["cache-control"] == "no-store"
    assert (
        client.post("/api/v1/auth/register", json={"email": "bad"}).headers["cache-control"]
        == "no-store"
    )
    assert "cache-control" not in client.get("/live").headers


def test_docs_enabled_without_csp_and_toggle_off(monkeypatch):
    from app.core import config

    on = TestClient(create_app())
    assert on.get("/docs").status_code == 200
    assert "content-security-policy" not in on.get("/docs").headers

    monkeypatch.setenv("ENABLE_DOCS", "false")
    monkeypatch.setenv("ENABLE_METRICS", "false")
    config.get_settings.cache_clear()
    try:
        off = TestClient(create_app())
        assert off.get("/docs").status_code == 404
        assert off.get("/redoc").status_code == 404
        assert off.get("/openapi.json").status_code == 404
        assert off.get("/metrics").status_code == 404
    finally:
        monkeypatch.undo()
        config.get_settings.cache_clear()


def test_hsts_only_in_production(monkeypatch):
    from app.core import config

    monkeypatch.setenv("ENVIRONMENT", "production")
    config.get_settings.cache_clear()
    try:
        r = TestClient(create_app()).get("/live")
        assert "max-age=" in r.headers["strict-transport-security"]
    finally:
        monkeypatch.undo()
        config.get_settings.cache_clear()


def test_cors_allows_only_configured_origins(monkeypatch):
    from app.core import config

    monkeypatch.setenv("CORS_ORIGINS", "https://app.example.com")
    config.get_settings.cache_clear()
    try:
        c = TestClient(create_app())
        ok = c.options(
            "/live",
            headers={"Origin": "https://app.example.com", "Access-Control-Request-Method": "GET"},
        )
        bad = c.options(
            "/live",
            headers={"Origin": "https://evil.example.net", "Access-Control-Request-Method": "GET"},
        )
        assert ok.headers.get("access-control-allow-origin") == "https://app.example.com"
        assert "access-control-allow-origin" not in bad.headers
    finally:
        monkeypatch.undo()
        config.get_settings.cache_clear()


def test_unhandled_error_returns_generic_500():
    app = create_app()

    @app.get("/boom")
    def boom():
        raise RuntimeError("secret internal detail")

    r = TestClient(app, raise_server_exceptions=False).get("/boom")
    assert r.status_code == 500
    assert r.json() == {"detail": "Internal server error"}


def test_lifespan_runs_cleanly():
    with TestClient(create_app()) as c:
        assert c.get("/live").status_code == 200


def test_openapi_has_no_sensitive_defaults(client):
    spec = client.get("/openapi.json").text
    assert not re.search(r"hashed_password", spec)
