"""Assembles the data an AI request may see. Every query is scoped to the caller's workspace."""
from __future__ import annotations

import json
import re

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ...models import Incident, LogUpload, SecurityEvent, utcnow

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EVENT_REF = re.compile(r"\bEVT-[0-9A-Z]{4,}\b", re.I)
_INCIDENT_REF = re.compile(r"\bINC-[0-9A-Z]{4,}\b", re.I)
_MAX_TEXT = 700


def _clip(value: str | None, limit: int = _MAX_TEXT) -> str | None:
    return value if value is None or len(value) <= limit else value[:limit] + " [truncated]"


def event_dict(event: SecurityEvent, with_evidence: bool = False) -> dict:
    data = {
        "ref": event.ref, "occurred_at": event.occurred_at.isoformat(), "source": event.source, "category": event.category,
        "event_type": event.event_type, "source_ip": event.source_ip, "destination_ip": event.destination_ip, "username": event.username,
        "severity": event.severity, "status": event.status, "description": _clip(event.description), "is_demo": event.is_demo,
    }
    if with_evidence:
        data["evidence"] = _clip(json.dumps(event.evidence, default=str), 3000)
    return data


def related_events(db: Session, event: SecurityEvent, limit: int = 15) -> list[SecurityEvent]:
    conditions = []
    if event.source_ip:
        conditions += [SecurityEvent.source_ip == event.source_ip, SecurityEvent.destination_ip == event.source_ip]
    if event.destination_ip:
        conditions.append(SecurityEvent.source_ip == event.destination_ip)
    if event.username:
        conditions.append(SecurityEvent.username == event.username)
    if not conditions:
        return []
    return list(db.scalars(
        select(SecurityEvent).where(SecurityEvent.workspace_id == event.workspace_id, SecurityEvent.id != event.id, or_(*conditions))
        .order_by(SecurityEvent.occurred_at.desc()).limit(limit)
    ).all())


def incident_dict(db: Session, incident: Incident) -> dict:
    return {
        "ref": incident.ref, "title": incident.title, "description": _clip(incident.description, 2000), "severity": incident.severity,
        "status": incident.status, "assignee": incident.assignee.full_name if incident.assignee else None, "is_demo": incident.is_demo,
        "created_at": incident.created_at.isoformat(), "updated_at": incident.updated_at.isoformat(),
        "notes": [{"at": n.created_at.isoformat(), "body": _clip(n.body)} for n in incident.notes[:15]],
        "linked_events": [event_dict(e, with_evidence=True) for e in incident.events[:25]],
    }


def upload_dict(upload: LogUpload) -> dict:
    result = upload.result
    data: dict = {"filename": upload.filename, "format": upload.detected_format, "status": upload.status, "is_demo": upload.is_demo}
    if result:
        data.update(
            total_records=result.total_records, parsed_records=result.parsed_records, unparsed_records=result.unparsed_records,
            suspicious_records=result.suspicious_records, auth_failures=result.auth_failures,
            fields_detected=result.fields_detected[:40], severity_distribution=result.severity_distribution,
            first_event_at=result.first_event_at.isoformat() if result.first_event_at else None,
            last_event_at=result.last_event_at.isoformat() if result.last_event_at else None,
            top_ips=result.top_ips[:15], findings=result.findings[:20], repeated_events=result.repeated_events,
        )
    return data


def resolve_context_object(db: Session, workspace_id: str, context_type: str | None, context_id: str | None):
    """Return the attached object only when it belongs to this workspace."""
    if not context_type or not context_id:
        return None
    model = {"event": SecurityEvent, "incident": Incident, "upload": LogUpload}.get(context_type)
    if model is None:
        return None
    return db.scalar(select(model).where(model.id == context_id, model.workspace_id == workspace_id))


def build_context(db: Session, workspace_id: str, question: str, context_type: str | None = None, context_id: str | None = None) -> dict:
    context: dict = {"generated_at": utcnow().isoformat()}
    attached = resolve_context_object(db, workspace_id, context_type, context_id)
    if isinstance(attached, SecurityEvent):
        context["focus_event"] = event_dict(attached, with_evidence=True)
        context["related_events"] = [event_dict(e) for e in related_events(db, attached)]
    elif isinstance(attached, Incident):
        context["focus_incident"] = incident_dict(db, attached)
    elif isinstance(attached, LogUpload):
        context["focus_upload"] = upload_dict(attached)

    mentioned_refs = {match.upper() for match in _EVENT_REF.findall(question)}
    if mentioned_refs:
        rows = db.scalars(select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id, SecurityEvent.ref.in_(mentioned_refs))).all()
        context["mentioned_events"] = [event_dict(e, with_evidence=True) for e in rows]
    mentioned_incidents = {match.upper() for match in _INCIDENT_REF.findall(question)}
    if mentioned_incidents:
        rows = db.scalars(select(Incident).where(Incident.workspace_id == workspace_id, Incident.ref.in_(mentioned_incidents))).unique().all()
        context["mentioned_incidents"] = [incident_dict(db, i) for i in rows]
    mentioned_ips = set(_IP.findall(question))
    if mentioned_ips:
        rows = db.scalars(
            select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id,
                                        or_(SecurityEvent.source_ip.in_(mentioned_ips), SecurityEvent.destination_ip.in_(mentioned_ips)))
            .order_by(SecurityEvent.occurred_at.desc()).limit(25)
        ).all()
        context["events_for_mentioned_ips"] = [event_dict(e) for e in rows]

    if not attached and not mentioned_refs and not mentioned_incidents and not mentioned_ips:
        recent = db.scalars(
            select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id, SecurityEvent.severity.in_(("critical", "high")),
                                        SecurityEvent.status.in_(("new", "investigating")))
            .order_by(SecurityEvent.occurred_at.desc()).limit(20)
        ).all()
        context["recent_open_high_severity_events"] = [event_dict(e) for e in recent]
        incidents = db.scalars(
            select(Incident).where(Incident.workspace_id == workspace_id, Incident.status.in_(("new", "investigating", "contained")))
            .order_by(Incident.updated_at.desc()).limit(5)
        ).unique().all()
        context["open_incidents"] = [{"ref": i.ref, "title": i.title, "severity": i.severity, "status": i.status, "is_demo": i.is_demo} for i in incidents]
        uploads = db.scalars(
            select(LogUpload).where(LogUpload.workspace_id == workspace_id, LogUpload.status == "completed").order_by(LogUpload.created_at.desc()).limit(3)
        ).all()
        context["recent_uploads"] = [{"filename": u.filename, "suspicious_records": u.result.suspicious_records if u.result else None,
                                      "total_records": u.result.total_records if u.result else None, "is_demo": u.is_demo} for u in uploads]

    counts = db.execute(select(SecurityEvent.severity, func.count()).where(SecurityEvent.workspace_id == workspace_id).group_by(SecurityEvent.severity)).all()
    context["workspace_event_totals_by_severity"] = {severity: count for severity, count in counts}
    return context
