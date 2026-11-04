"""Security events: search, inspection, triage, AI explanation, export and ingestion."""
from __future__ import annotations

import random
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Query, Request, Response
from sqlalchemy import or_, select

from ..deps import DB, CurrentUser, Writer, audit
from ..models import AIAnalysisResult, Incident, IncidentEvent, Integration, SecurityEvent, Workspace, utcnow
from ..schemas import AIAnalysisOut, EventDetail, EventOut, EventUpdate, IngestBatch, Page
from ..security import client_ip, enforce_rate_limit, hash_token
from ..services import metrics
from ..services.ai.base import AIError
from ..services.ai.context import related_events
from ..services.ai.service import analyse_event
from ..services.seed import _random_event
from ..utils import like_pattern, owned_or_404, paginate, to_csv

router = APIRouter(tags=["events"])
_SORTABLE = {"occurred_at": SecurityEvent.occurred_at, "ref": SecurityEvent.ref, "event_type": SecurityEvent.event_type, "source_ip": SecurityEvent.source_ip,
             "destination_ip": SecurityEvent.destination_ip, "severity": SecurityEvent.severity, "status": SecurityEvent.status, "category": SecurityEvent.category}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _filtered(workspace_id: str, q, severity, category, event_type, status, start, end, since, upload_id, source_kind):
    query = select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id)
    if q:
        pattern = like_pattern(q.strip())
        query = query.where(or_(SecurityEvent.ref.ilike(pattern, escape="\\"), SecurityEvent.description.ilike(pattern, escape="\\"), SecurityEvent.source_ip.ilike(pattern, escape="\\"),
                                SecurityEvent.destination_ip.ilike(pattern, escape="\\"), SecurityEvent.username.ilike(pattern, escape="\\"), SecurityEvent.event_type.ilike(pattern, escape="\\")))
    if severity:
        query = query.where(SecurityEvent.severity.in_(severity))
    if category:
        query = query.where(SecurityEvent.category.in_(category))
    if event_type:
        query = query.where(SecurityEvent.event_type.in_(event_type))
    if status:
        query = query.where(SecurityEvent.status.in_(status))
    if start:
        query = query.where(SecurityEvent.occurred_at >= start)
    if end:
        query = query.where(SecurityEvent.occurred_at <= end)
    if since:
        query = query.where(SecurityEvent.created_at > since)
    if upload_id:
        query = query.where(SecurityEvent.upload_id == upload_id)
    if source_kind in {"api", "upload", "demo"}:
        query = query.where(SecurityEvent.ingest_channel == source_kind)
    return query


_ListSeverity = Annotated[list[str] | None, Query(max_length=5)]
_ListStrings = Annotated[list[str] | None, Query(max_length=30)]


@router.get("/events", response_model=Page[EventOut])
def list_events(
    user: CurrentUser, db: DB,
    q: Annotated[str | None, Query(max_length=200)] = None,
    severity: _ListSeverity = None, category: _ListStrings = None, event_type: _ListStrings = None, status: _ListStrings = None,
    start: datetime | None = None, end: datetime | None = None, since: datetime | None = None,
    upload_id: Annotated[str | None, Query(max_length=36)] = None, channel: Annotated[str | None, Query(max_length=10)] = None,
    sort: str = "occurred_at", order: str = "desc",
    page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=200)] = 25,
):
    if sort not in _SORTABLE:
        raise HTTPException(status_code=422, detail="Unknown sort column.")
    query = _filtered(user.workspace_id, q, severity, category, event_type, status, start, end, since, upload_id, channel)
    column = _SORTABLE[sort]
    if sort == "severity":
        from sqlalchemy import case

        column = case(_SEVERITY_RANK, value=SecurityEvent.severity)
    query = query.order_by(column.asc() if order == "asc" else column.desc(), SecurityEvent.id)
    items, total = paginate(db, query, page, page_size)
    return Page(items=[EventOut.model_validate(e) for e in items], total=total, page=page, page_size=page_size)


@router.get("/events/facets")
def facets(user: CurrentUser, db: DB) -> dict:
    ws = SecurityEvent.workspace_id == user.workspace_id
    return {"categories": sorted(db.scalars(select(SecurityEvent.category).where(ws).distinct()).all()),
            "event_types": sorted(db.scalars(select(SecurityEvent.event_type).where(ws).distinct()).all())}


@router.get("/events/export")
def export_events(
    request: Request, user: CurrentUser, db: DB,
    q: Annotated[str | None, Query(max_length=200)] = None, severity: _ListSeverity = None, category: _ListStrings = None, event_type: _ListStrings = None,
    status: _ListStrings = None, start: datetime | None = None, end: datetime | None = None, upload_id: Annotated[str | None, Query(max_length=36)] = None,
) -> Response:
    enforce_rate_limit(f"export:{user.id}", 20, 60)
    query = _filtered(user.workspace_id, q, severity, category, event_type, status, start, end, None, upload_id, None).order_by(SecurityEvent.occurred_at.desc()).limit(50_000)
    rows = [[e.ref, e.occurred_at.isoformat(), e.source, e.category, e.event_type, e.source_ip, e.destination_ip, e.username, e.severity, e.status, e.analysis_status,
             "synthetic demo" if e.is_demo else e.ingest_channel, e.description] for e in db.scalars(query).all()]
    audit(db, "events.exported", user=user, request=request, rows=len(rows))
    db.commit()
    body = to_csv(["event_id", "timestamp", "source", "category", "event_type", "source_ip", "destination_ip", "username", "severity", "status", "analysis_status", "origin", "description"], rows)
    return Response(body, media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="sentinelcore-events.csv"'})


@router.post("/events/simulate", response_model=EventOut, status_code=201)
def simulate_event(request: Request, user: Writer, db: DB):
    """Inject one clearly marked synthetic event, to show the live feed working without a real source."""
    enforce_rate_limit(f"simulate:{user.id}", 60, 60)
    rng = random.Random()  # nosec B311 - synthetic data only
    event = _random_event(rng, user.workspace_id, utcnow())
    event.status = "new"
    db.add(event)
    db.flush()
    audit(db, "event.simulated", user=user, request=request, target_type="event", target_id=event.id)
    db.commit()
    return event


def _latest_analysis(db, event: SecurityEvent) -> AIAnalysisResult | None:
    return db.scalar(select(AIAnalysisResult).where(AIAnalysisResult.workspace_id == event.workspace_id, AIAnalysisResult.subject_type == "event", AIAnalysisResult.subject_id == event.id)
                     .order_by(AIAnalysisResult.created_at.desc()))


@router.get("/events/{event_id}", response_model=EventDetail)
def get_event(event_id: str, user: CurrentUser, db: DB) -> EventDetail:
    event = owned_or_404(db, SecurityEvent, event_id, user.workspace_id, "Event")
    related = related_events(db, event, limit=10)
    analysis = _latest_analysis(db, event)
    incidents = db.execute(select(Incident.id, Incident.ref, Incident.title).join(IncidentEvent, IncidentEvent.incident_id == Incident.id)
                           .where(IncidentEvent.event_id == event.id, Incident.workspace_id == user.workspace_id)).all()
    base = EventOut.model_validate(event).model_dump()
    return EventDetail(**base, evidence=event.evidence, risk=metrics.risk_assessment(db, event, len(related)), related=[EventOut.model_validate(r) for r in related],
                       next_steps=metrics.next_steps(event), ai_analysis=AIAnalysisOut.model_validate(analysis) if analysis else None,
                       incidents=[{"id": i.id, "ref": i.ref, "title": i.title} for i in incidents])


@router.patch("/events/{event_id}", response_model=EventOut)
def update_event(event_id: str, payload: EventUpdate, request: Request, user: Writer, db: DB):
    event = owned_or_404(db, SecurityEvent, event_id, user.workspace_id, "Event")
    previous = event.status
    event.status = payload.status
    audit(db, "event.status_changed", user=user, request=request, target_type="event", target_id=event.id, previous=previous, status=payload.status)
    db.commit()
    return event


@router.post("/events/{event_id}/analyze", response_model=AIAnalysisOut, status_code=201)
def analyze_event(event_id: str, request: Request, user: Writer, db: DB):
    enforce_rate_limit(f"ai:{user.id}", 20, 60)
    event = owned_or_404(db, SecurityEvent, event_id, user.workspace_id, "Event")
    try:
        outcome = analyse_event(db, user.workspace, event)
    except AIError as exc:
        audit(db, "ai.failed", user=user, request=request, target_type="event", target_id=event.id, kind=exc.kind)
        db.commit()
        raise HTTPException(status_code=exc.status_code, detail=exc.user_message) from exc
    row = AIAnalysisResult(workspace_id=user.workspace_id, subject_type="event", subject_id=event.id, mode=outcome.mode, provider=outcome.provider, model=outcome.model, content=outcome.data,
                           input_tokens=outcome.input_tokens, output_tokens=outcome.output_tokens, duration_ms=outcome.duration_ms, created_by_id=user.id)
    db.add(row)
    event.analysis_status = "ai_analyzed" if outcome.mode == "live" else "demo_analyzed"
    audit(db, "ai.event_analyzed", user=user, request=request, target_type="event", target_id=event.id, mode=outcome.mode, provider=outcome.provider,
          input_tokens=outcome.input_tokens, output_tokens=outcome.output_tokens)
    db.commit()
    return row


@router.post("/ingest/events", status_code=202, tags=["ingest"])
def ingest_events(payload: IngestBatch, request: Request, db: DB, x_api_key: Annotated[str | None, Header(max_length=200)] = None) -> dict:
    """Machine-to-machine ingestion, authenticated by a workspace token (not a browser session)."""
    enforce_rate_limit(f"ingest-ip:{client_ip(request)}", 300, 60)
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-API-Key header.")
    row = db.scalar(select(Integration).where(Integration.provider == "ingest", Integration.encrypted_key == hash_token(x_api_key), Integration.enabled.is_(True)))
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid API key.")
    workspace = db.get(Workspace, row.workspace_id)
    created = [
        SecurityEvent(workspace_id=workspace.id, occurred_at=item.occurred_at or utcnow(), source=item.source, ingest_channel="api", category=item.category, event_type=item.event_type,
                      severity=item.severity, description=item.description, source_ip=item.source_ip, destination_ip=item.destination_ip, username=item.username,
                      country_code=item.country_code.upper() if item.country_code else None, evidence=item.evidence)
        for item in payload.events
    ]
    db.add_all(created)
    db.flush()
    audit(db, "events.ingested", workspace_id=workspace.id, actor_email="ingest-api", request=request, count=len(created))
    db.commit()
    return {"accepted": len(created), "ids": [event.id for event in created]}
