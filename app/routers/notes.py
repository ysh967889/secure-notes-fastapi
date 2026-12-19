"""Notes CRUD with RBAC + ownership checks (IDOR/BOLA prevention).

Policy for a single note:
  * admin  -> full access.
  * viewer -> read if owner OR team-shared; write only if owner.
  * A private note owned by someone else answers 404 (its existence is not revealed).
  * A team-shared note the viewer can already see but does not own answers 403 on write.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Response, status
from sqlalchemy import or_, select

from app.audit import record_audit
from app.db.models import Note, Role, User
from app.deps import CurrentUser, DbSession
from app.schemas import NoteCreate, NoteOut, NoteUpdate

router = APIRouter(prefix="/api/v1/notes", tags=["notes"])

Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=100_000)]


def _forbidden(detail: str = "Forbidden") -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, detail=detail)


def _load_note(db: DbSession, user: User, note_id: uuid.UUID, *, write: bool) -> Note:
    note = db.scalar(select(Note).where(Note.id == note_id))
    if note is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Note not found")
    if user.role == Role.admin or note.owner_id == user.id:
        return note
    if not note.is_team_shared:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Note not found")
    if write:
        raise _forbidden("Only the owner or an admin can modify this note")
    return note


@router.get("", response_model=list[NoteOut])
def list_notes(
    user: CurrentUser, db: DbSession, limit: Limit = 20, offset: Offset = 0
) -> list[Note]:
    stmt = select(Note)
    if user.role != Role.admin:
        stmt = stmt.where(or_(Note.owner_id == user.id, Note.is_team_shared.is_(True)))
    stmt = stmt.order_by(Note.created_at.desc(), Note.id).limit(limit).offset(offset)
    return list(db.scalars(stmt))


@router.post("", response_model=NoteOut, status_code=status.HTTP_201_CREATED)
def create_note(payload: NoteCreate, user: CurrentUser, db: DbSession) -> Note:
    if payload.is_team_shared and user.role != Role.admin:
        raise _forbidden("Only admins can create team-shared notes")
    note = Note(
        title=payload.title,
        content=payload.content,
        is_team_shared=payload.is_team_shared,
        owner_id=user.id,  # never taken from the request body
    )
    db.add(note)
    db.flush()
    record_audit(db, user_id=user.id, action="note.create", status_code=201, resource_id=note.id)
    db.commit()
    return note


@router.get("/{note_id}", response_model=NoteOut)
def get_note(note_id: uuid.UUID, user: CurrentUser, db: DbSession) -> Note:
    return _load_note(db, user, note_id, write=False)


@router.patch("/{note_id}", response_model=NoteOut)
def update_note(note_id: uuid.UUID, payload: NoteUpdate, user: CurrentUser, db: DbSession) -> Note:
    note = _load_note(db, user, note_id, write=True)
    if payload.is_team_shared is True and user.role != Role.admin:
        raise _forbidden("Only admins can share notes with the team")
    for field in payload.model_fields_set:
        value = getattr(payload, field)
        if value is None:
            continue
        setattr(note, field, value)
    record_audit(db, user_id=user.id, action="note.update", status_code=200, resource_id=note.id)
    db.commit()
    return note


@router.delete("/{note_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_note(note_id: uuid.UUID, user: CurrentUser, db: DbSession) -> Response:
    note = _load_note(db, user, note_id, write=True)
    resource_id = note.id
    db.delete(note)
    record_audit(
        db, user_id=user.id, action="note.delete", status_code=204, resource_id=resource_id
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
