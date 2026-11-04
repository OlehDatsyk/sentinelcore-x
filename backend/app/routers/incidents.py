"""Incident management with notes, event links and a full activity timeline."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import case, delete, func, or_, select

from ..deps import DB, CurrentUser, Writer, audit
from ..models import Incident, IncidentActivity, IncidentEvent, IncidentNote, SecurityEvent, User, utcnow
from ..schemas import IncidentDetail, IncidentIn, IncidentOut, IncidentUpdate, LinkEventsIn, NoteIn, NoteOut, Page
from ..utils import like_pattern, owned_or_404

router = APIRouter(prefix="/incidents", tags=["incidents"])
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _log(db, incident: Incident, user: User, action: str, detail: str) -> None:
    db.add(IncidentActivity(incident_id=incident.id, actor_id=user.id, action=action, detail=detail[:500]))
    incident.updated_at = utcnow()


def _assignee(db, workspace_id: str, assignee_id: str | None) -> User | None:
    if not assignee_id:
        return None
    member = db.scalar(select(User).where(User.id == assignee_id, User.workspace_id == workspace_id, User.is_active.is_(True)))
    if member is None:
        raise HTTPException(status_code=422, detail="The assignee is not an active member of this workspace.")
    return member


def _owned_events(db, workspace_id: str, event_ids: list[str]) -> list[SecurityEvent]:
    rows = list(db.scalars(select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id, SecurityEvent.id.in_(event_ids))).all())
    if len(rows) != len(set(event_ids)):
        raise HTTPException(status_code=422, detail="One or more events were not found in this workspace.")
    return rows


def _detail(db, incident: Incident) -> IncidentDetail:
    db.refresh(incident)
    base = IncidentOut.model_validate(incident).model_dump()
    base["event_count"] = len(incident.events)
    return IncidentDetail(**base, notes=incident.notes, activity=incident.activity, events=incident.events)


@router.get("", response_model=Page[IncidentOut])
def list_incidents(
    user: CurrentUser, db: DB,
    q: Annotated[str | None, Query(max_length=200)] = None,
    status: Annotated[list[str] | None, Query(max_length=5)] = None, severity: Annotated[list[str] | None, Query(max_length=5)] = None,
    assignee_id: Annotated[str | None, Query(max_length=36)] = None,
    sort: str = "updated_at", order: str = "desc",
    page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    conditions = [Incident.workspace_id == user.workspace_id]
    if q:
        pattern = like_pattern(q.strip())
        conditions.append(or_(Incident.ref.ilike(pattern, escape="\\"), Incident.title.ilike(pattern, escape="\\"), Incident.description.ilike(pattern, escape="\\")))
    if status:
        conditions.append(Incident.status.in_(status))
    if severity:
        conditions.append(Incident.severity.in_(severity))
    if assignee_id == "unassigned":
        conditions.append(Incident.assignee_id.is_(None))
    elif assignee_id:
        conditions.append(Incident.assignee_id == assignee_id)
    columns = {"updated_at": Incident.updated_at, "created_at": Incident.created_at, "title": Incident.title, "status": Incident.status, "severity": case(_SEVERITY_RANK, value=Incident.severity)}
    if sort not in columns:
        raise HTTPException(status_code=422, detail="Unknown sort column.")
    total = db.scalar(select(func.count()).select_from(Incident).where(*conditions)) or 0
    query = select(Incident).where(*conditions).order_by(columns[sort].asc() if order == "asc" else columns[sort].desc(), Incident.id).offset((page - 1) * page_size).limit(page_size)
    rows = db.scalars(query).unique().all()
    counts = dict(db.execute(select(IncidentEvent.incident_id, func.count()).where(IncidentEvent.incident_id.in_([r.id for r in rows])).group_by(IncidentEvent.incident_id)).all()) if rows else {}
    items = []
    for row in rows:
        item = IncidentOut.model_validate(row)
        item.event_count = counts.get(row.id, 0)
        items.append(item)
    return Page(items=items, total=total, page=page, page_size=page_size)


@router.post("", response_model=IncidentDetail, status_code=201)
def create_incident(payload: IncidentIn, request: Request, user: Writer, db: DB):
    assignee = _assignee(db, user.workspace_id, payload.assignee_id)
    events = _owned_events(db, user.workspace_id, payload.event_ids) if payload.event_ids else []
    incident = Incident(workspace_id=user.workspace_id, title=payload.title.strip(), description=payload.description, severity=payload.severity, status=payload.status,
                        assignee_id=assignee.id if assignee else None, created_by_id=user.id)
    db.add(incident)
    db.flush()
    _log(db, incident, user, "created", f"Incident created with severity {payload.severity}")
    if assignee:
        _log(db, incident, user, "assigned", f"Assigned to {assignee.full_name}")
    for event in events:
        db.add(IncidentEvent(incident_id=incident.id, event_id=event.id))
    if events:
        _log(db, incident, user, "events_linked", f"Linked {len(events)} events")
    audit(db, "incident.created", user=user, request=request, target_type="incident", target_id=incident.id)
    db.commit()
    return _detail(db, incident)


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: str, user: CurrentUser, db: DB):
    return _detail(db, owned_or_404(db, Incident, incident_id, user.workspace_id, "Incident"))


@router.patch("/{incident_id}", response_model=IncidentDetail)
def update_incident(incident_id: str, payload: IncidentUpdate, request: Request, user: Writer, db: DB):
    incident = owned_or_404(db, Incident, incident_id, user.workspace_id, "Incident")
    changes = payload.model_dump(exclude_unset=True)
    if "title" in changes and changes["title"] and changes["title"] != incident.title:
        _log(db, incident, user, "edited", f"Title changed to \"{changes['title']}\"")
        incident.title = changes["title"].strip()
    if "description" in changes and changes["description"] is not None and changes["description"] != incident.description:
        incident.description = changes["description"]
        _log(db, incident, user, "edited", "Description updated")
    if changes.get("severity") and changes["severity"] != incident.severity:
        _log(db, incident, user, "severity_changed", f"Severity changed from {incident.severity} to {changes['severity']}")
        incident.severity = changes["severity"]
    if changes.get("status") and changes["status"] != incident.status:
        _log(db, incident, user, "status_changed", f"Status changed from {incident.status} to {changes['status']}")
        incident.status = changes["status"]
    if "assignee_id" in changes and changes["assignee_id"] != incident.assignee_id:
        member = _assignee(db, user.workspace_id, changes["assignee_id"])
        incident.assignee_id = member.id if member else None
        _log(db, incident, user, "assigned", f"Assigned to {member.full_name}" if member else "Assignee removed")
    audit(db, "incident.updated", user=user, request=request, target_type="incident", target_id=incident.id, fields=sorted(changes))
    db.commit()
    return _detail(db, incident)


@router.delete("/{incident_id}", status_code=204)
def delete_incident(incident_id: str, request: Request, user: Writer, db: DB) -> Response:
    incident = owned_or_404(db, Incident, incident_id, user.workspace_id, "Incident")
    audit(db, "incident.deleted", user=user, request=request, target_type="incident", target_id=incident.id, ref=incident.ref, title=incident.title)
    db.delete(incident)
    db.commit()
    return Response(status_code=204)


@router.post("/{incident_id}/notes", response_model=NoteOut, status_code=201)
def add_note(incident_id: str, payload: NoteIn, request: Request, user: Writer, db: DB):
    incident = owned_or_404(db, Incident, incident_id, user.workspace_id, "Incident")
    note = IncidentNote(incident_id=incident.id, author_id=user.id, body=payload.body.strip())
    db.add(note)
    _log(db, incident, user, "note_added", "Investigation note added")
    audit(db, "incident.note_added", user=user, request=request, target_type="incident", target_id=incident.id)
    db.commit()
    db.refresh(note)
    return note


@router.post("/{incident_id}/events", response_model=IncidentDetail)
def link_events(incident_id: str, payload: LinkEventsIn, request: Request, user: Writer, db: DB):
    incident = owned_or_404(db, Incident, incident_id, user.workspace_id, "Incident")
    events = _owned_events(db, user.workspace_id, payload.event_ids)
    existing = set(db.scalars(select(IncidentEvent.event_id).where(IncidentEvent.incident_id == incident.id)).all())
    new = [event for event in events if event.id not in existing]
    for event in new:
        db.add(IncidentEvent(incident_id=incident.id, event_id=event.id))
    if new:
        _log(db, incident, user, "events_linked", "Linked " + ", ".join(event.ref for event in new[:6]) + (f" and {len(new) - 6} more" if len(new) > 6 else ""))
    audit(db, "incident.events_linked", user=user, request=request, target_type="incident", target_id=incident.id, count=len(new))
    db.commit()
    return _detail(db, incident)


@router.delete("/{incident_id}/events/{event_id}", response_model=IncidentDetail)
def unlink_event(incident_id: str, event_id: str, request: Request, user: Writer, db: DB):
    incident = owned_or_404(db, Incident, incident_id, user.workspace_id, "Incident")
    event = owned_or_404(db, SecurityEvent, event_id, user.workspace_id, "Event")
    db.execute(delete(IncidentEvent).where(IncidentEvent.incident_id == incident.id, IncidentEvent.event_id == event.id))
    _log(db, incident, user, "event_unlinked", f"Unlinked {event.ref}")
    audit(db, "incident.event_unlinked", user=user, request=request, target_type="incident", target_id=incident.id, event=event.ref)
    db.commit()
    return _detail(db, incident)
