import uuid

from app.db.models import Note

ADMIN_USERS = "/api/v1/admin/users"
AUDIT = "/api/v1/admin/audit-logs"
NOTES = "/api/v1/notes"


def role_url(user_id):
    return f"/api/v1/admin/users/{user_id}/role"


# ---- RBAC matrix ---------------------------------------------------------------------------


def test_viewer_forbidden_on_all_admin_routes(client, viewer_a, viewer_b, auth_header):
    h = auth_header(viewer_a)
    assert client.get(ADMIN_USERS, headers=h).status_code == 403
    assert client.patch(role_url(viewer_b.id), json={"role": "admin"}, headers=h).status_code == 403
    assert client.get(AUDIT, headers=h).status_code == 403


def test_unauthenticated_admin_routes_are_401(client, viewer_a):
    assert client.get(ADMIN_USERS).status_code == 401
    assert client.patch(role_url(viewer_a.id), json={"role": "admin"}).status_code == 401
    assert client.get(AUDIT).status_code == 401


def test_denied_admin_attempt_is_audited(client, admin_user, viewer_a, auth_header):
    client.get(ADMIN_USERS, headers=auth_header(viewer_a))
    logs = client.get(AUDIT, headers=auth_header(admin_user)).json()
    assert any(e["action"] == "authz.denied" and e["user_id"] == str(viewer_a.id) for e in logs)


def test_admin_lists_users_with_pagination(client, admin_user, viewer_a, viewer_b, auth_header):
    h = auth_header(admin_user)
    users = client.get(ADMIN_USERS, headers=h).json()
    assert {u["email"] for u in users} == {admin_user.email, viewer_a.email, viewer_b.email}
    assert all("hashed_password" not in u for u in users)
    assert len(client.get(f"{ADMIN_USERS}?limit=1", headers=h).json()) == 1
    assert client.get(f"{ADMIN_USERS}?limit=0", headers=h).status_code == 422
    assert client.get(f"{ADMIN_USERS}?offset=-1", headers=h).status_code == 422


def test_admin_promotes_and_demotes(client, admin_user, viewer_a, auth_header):
    h = auth_header(admin_user)
    r = client.patch(role_url(viewer_a.id), json={"role": "admin"}, headers=h)
    assert r.status_code == 200 and r.json()["role"] == "admin"
    # promoted user's very next request already has admin power (role read from DB)
    assert client.get(ADMIN_USERS, headers=auth_header(viewer_a)).status_code == 200
    r = client.patch(role_url(viewer_a.id), json={"role": "viewer"}, headers=h)
    assert r.status_code == 200 and r.json()["role"] == "viewer"
    assert client.get(ADMIN_USERS, headers=auth_header(viewer_a)).status_code == 403


def test_admin_self_demotion_blocked(client, admin_user, auth_header):
    r = client.patch(
        role_url(admin_user.id), json={"role": "viewer"}, headers=auth_header(admin_user)
    )
    assert r.status_code == 400


def test_role_update_validation_and_missing_user(client, admin_user, viewer_a, auth_header):
    h = auth_header(admin_user)
    assert client.patch(role_url(viewer_a.id), json={"role": "root"}, headers=h).status_code == 422
    assert (
        client.patch(role_url(uuid.uuid4()), json={"role": "admin"}, headers=h).status_code == 404
    )
    assert client.patch(role_url("bad-uuid"), json={"role": "admin"}, headers=h).status_code == 422


def test_admin_views_audit_logs(client, admin_user, viewer_a, auth_header, create_note):
    create_note(viewer_a, "audited")
    logs = client.get(AUDIT, headers=auth_header(admin_user)).json()
    assert any(e["action"] == "note.create" and e["user_id"] == str(viewer_a.id) for e in logs)
    assert set(logs[0]) == {"id", "user_id", "action", "resource_id", "status_code", "created_at"}


# ---- IDOR / BOLA ---------------------------------------------------------------------------


def test_cross_user_private_note_is_hidden_and_untouched(
    client, viewer_a, viewer_b, auth_header, create_note, db_session
):
    note = create_note(viewer_a, "A private")
    url = f"{NOTES}/{note['id']}"
    hb = auth_header(viewer_b)

    assert client.get(url, headers=hb).status_code == 404
    assert client.patch(url, json={"title": "pwned"}, headers=hb).status_code == 404
    assert client.delete(url, headers=hb).status_code == 404

    row = db_session.get(Note, uuid.UUID(note["id"]))
    assert row is not None and row.title == "A private"


def test_404_for_foreign_private_equals_404_for_nonexistent(
    client, viewer_a, viewer_b, auth_header, create_note
):
    note = create_note(viewer_a)
    hb = auth_header(viewer_b)
    foreign = client.get(f"{NOTES}/{note['id']}", headers=hb)
    missing = client.get(f"{NOTES}/{uuid.uuid4()}", headers=hb)
    assert foreign.status_code == missing.status_code == 404
    assert foreign.json() == missing.json()


def test_list_scoping_for_viewers(client, admin_user, viewer_a, viewer_b, auth_header, create_note):
    mine = create_note(viewer_a, "mine")
    theirs = create_note(viewer_b, "theirs-private")
    shared = create_note(admin_user, "team-wide", is_team_shared=True)
    admin_private = create_note(admin_user, "admin-private")

    ids = {n["id"] for n in client.get(NOTES, headers=auth_header(viewer_a)).json()}
    assert ids == {mine["id"], shared["id"]}
    assert theirs["id"] not in ids and admin_private["id"] not in ids

    admin_ids = {n["id"] for n in client.get(NOTES, headers=auth_header(admin_user)).json()}
    assert admin_ids == {mine["id"], theirs["id"], shared["id"], admin_private["id"]}


def test_viewer_reads_but_cannot_modify_admin_shared_note(
    client, admin_user, viewer_a, auth_header, create_note, db_session
):
    shared = create_note(admin_user, "announcement", is_team_shared=True)
    url = f"{NOTES}/{shared['id']}"
    ha = auth_header(viewer_a)

    assert client.get(url, headers=ha).status_code == 200
    assert client.patch(url, json={"title": "defaced"}, headers=ha).status_code == 403
    assert client.delete(url, headers=ha).status_code == 403
    assert db_session.get(Note, uuid.UUID(shared["id"])).title == "announcement"


def test_viewer_cannot_create_shared_note(client, viewer_a, auth_header):
    r = client.post(
        NOTES, json={"title": "x", "is_team_shared": True}, headers=auth_header(viewer_a)
    )
    assert r.status_code == 403


def test_viewer_cannot_flip_shared_flag_on_own_note(client, viewer_a, auth_header, create_note):
    note = create_note(viewer_a)
    r = client.patch(
        f"{NOTES}/{note['id']}", json={"is_team_shared": True}, headers=auth_header(viewer_a)
    )
    assert r.status_code == 403
    assert (
        client.get(f"{NOTES}/{note['id']}", headers=auth_header(viewer_a)).json()["is_team_shared"]
        is False
    )


def test_owner_id_in_body_is_rejected(client, viewer_a, viewer_b, auth_header):
    r = client.post(
        NOTES, json={"title": "x", "owner_id": str(viewer_b.id)}, headers=auth_header(viewer_a)
    )
    assert r.status_code == 422


def test_owner_is_always_current_user(client, viewer_a, auth_header, create_note):
    assert create_note(viewer_a)["owner_id"] == str(viewer_a.id)


def test_admin_can_read_edit_delete_any_note_and_is_audited(
    client, admin_user, viewer_a, auth_header, create_note
):
    h = auth_header(admin_user)
    note = create_note(viewer_a, "viewer private")
    url = f"{NOTES}/{note['id']}"

    assert client.get(url, headers=h).status_code == 200
    r = client.patch(url, json={"title": "moderated", "is_team_shared": True}, headers=h)
    assert r.status_code == 200 and r.json()["title"] == "moderated" and r.json()["is_team_shared"]
    assert r.json()["owner_id"] == str(viewer_a.id)  # ownership unchanged
    assert client.delete(url, headers=h).status_code == 204
    assert client.get(url, headers=h).status_code == 404

    logs = client.get(AUDIT, headers=h).json()
    admin_actions = {e["action"] for e in logs if e["user_id"] == str(admin_user.id)}
    assert {"note.update", "note.delete"} <= admin_actions
    assert any(e["resource_id"] == note["id"] and e["action"] == "note.delete" for e in logs)


def test_notes_require_authentication(client):
    assert client.get(NOTES).status_code == 401
    assert client.post(NOTES, json={"title": "x"}).status_code == 401
    assert client.get(f"{NOTES}/{uuid.uuid4()}").status_code == 401
