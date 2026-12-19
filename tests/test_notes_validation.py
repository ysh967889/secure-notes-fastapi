import pytest

NOTES = "/api/v1/notes"


def test_full_crud_lifecycle_for_owner(client, viewer_a, auth_header):
    h = auth_header(viewer_a)
    created = client.post(NOTES, json={"title": "  Hello  ", "content": "World"}, headers=h)
    assert created.status_code == 201
    note = created.json()
    assert note["title"] == "Hello"  # stripped
    url = f"{NOTES}/{note['id']}"

    assert client.get(url, headers=h).json()["content"] == "World"
    r = client.patch(url, json={"content": "Updated"}, headers=h)
    assert (
        r.status_code == 200 and r.json()["content"] == "Updated" and r.json()["title"] == "Hello"
    )
    assert [n["id"] for n in client.get(NOTES, headers=h).json()] == [note["id"]]
    assert client.delete(url, headers=h).status_code == 204
    assert client.get(url, headers=h).status_code == 404
    assert client.delete(url, headers=h).status_code == 404


def test_full_crud_lifecycle_for_admin_with_sharing(client, admin_user, auth_header):
    h = auth_header(admin_user)
    r = client.post(NOTES, json={"title": "Shared", "is_team_shared": True}, headers=h)
    assert r.status_code == 201 and r.json()["is_team_shared"] is True
    url = f"{NOTES}/{r.json()['id']}"
    assert (
        client.patch(url, json={"is_team_shared": False}, headers=h).json()["is_team_shared"]
        is False
    )
    assert client.delete(url, headers=h).status_code == 204


def test_partial_patch_ignores_explicit_nulls(client, viewer_a, auth_header, create_note):
    note = create_note(viewer_a, "Keep me")
    r = client.patch(f"{NOTES}/{note['id']}", json={"title": None}, headers=auth_header(viewer_a))
    assert r.status_code == 200 and r.json()["title"] == "Keep me"


@pytest.mark.parametrize(
    "payload",
    [
        {"title": ""},
        {"title": "   "},
        {"title": "t" * 201},
        {"title": "ok", "content": "c" * 10_001},
        {"content": "no title"},
        {"title": "ok", "unknown_field": 1},
    ],
)
def test_create_validation_errors(client, viewer_a, auth_header, payload):
    assert client.post(NOTES, json=payload, headers=auth_header(viewer_a)).status_code == 422


def test_max_length_boundaries_accepted(client, viewer_a, auth_header):
    r = client.post(
        NOTES, json={"title": "t" * 200, "content": "c" * 10_000}, headers=auth_header(viewer_a)
    )
    assert r.status_code == 201


def test_update_validation_errors(client, viewer_a, auth_header, create_note):
    note = create_note(viewer_a)
    url, h = f"{NOTES}/{note['id']}", auth_header(viewer_a)
    assert client.patch(url, json={"title": ""}, headers=h).status_code == 422
    assert client.patch(url, json={"content": "c" * 10_001}, headers=h).status_code == 422
    assert client.patch(url, json={"owner_id": str(viewer_a.id)}, headers=h).status_code == 422


@pytest.mark.parametrize("method", ["get", "patch", "delete"])
def test_invalid_uuid_path_param(client, viewer_a, auth_header, method):
    kwargs = {"json": {"title": "x"}} if method == "patch" else {}
    r = getattr(client, method)(f"{NOTES}/not-a-uuid", headers=auth_header(viewer_a), **kwargs)
    assert r.status_code == 422


def test_sql_injection_strings_stored_literally(client, viewer_a, auth_header):
    h = auth_header(viewer_a)
    payload = "' OR '1'='1'; DROP TABLE notes;--"
    r = client.post(NOTES, json={"title": payload, "content": payload}, headers=h)
    assert r.status_code == 201
    note_id = r.json()["id"]
    got = client.get(f"{NOTES}/{note_id}", headers=h).json()
    assert got["title"] == payload and got["content"] == payload
    # table still exists and only OUR note is returned
    assert [n["id"] for n in client.get(NOTES, headers=h).json()] == [note_id]


def test_sql_injection_in_login_and_query_params(client, viewer_a, auth_header):
    r = client.post(
        "/api/v1/auth/login", data={"username": "' OR '1'='1", "password": "' OR '1'='1"}
    )
    assert r.status_code == 401
    assert (
        client.get(f"{NOTES}?limit=1;DROP TABLE notes", headers=auth_header(viewer_a)).status_code
        == 422
    )


def test_xss_payload_is_returned_as_json_not_html(client, viewer_a, auth_header):
    h = auth_header(viewer_a)
    xss = "<script>alert('xss')</script><img src=x onerror=alert(1)>"
    note = client.post(NOTES, json={"title": "xss", "content": xss}, headers=h).json()
    r = client.get(f"{NOTES}/{note['id']}", headers=h)
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.json()["content"] == xss


def test_pagination(client, viewer_a, auth_header, create_note):
    h = auth_header(viewer_a)
    for i in range(5):
        create_note(viewer_a, f"n{i}")
    assert len(client.get(f"{NOTES}?limit=2", headers=h).json()) == 2
    assert len(client.get(f"{NOTES}?limit=10&offset=3", headers=h).json()) == 2
    page1 = {n["id"] for n in client.get(f"{NOTES}?limit=3&offset=0", headers=h).json()}
    page2 = {n["id"] for n in client.get(f"{NOTES}?limit=3&offset=3", headers=h).json()}
    assert page1.isdisjoint(page2) and len(page1 | page2) == 5


@pytest.mark.parametrize(
    "query", ["limit=0", "limit=101", "limit=abc", "offset=-1", "offset=100001"]
)
def test_pagination_bounds_rejected(client, viewer_a, auth_header, query):
    assert client.get(f"{NOTES}?{query}", headers=auth_header(viewer_a)).status_code == 422
