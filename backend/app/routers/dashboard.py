"""Dashboard aggregates, health, global search and notifications."""
from __future__ import annotations

import time
from pathlib import Path

from fastapi import APIRouter, Query, Response
from sqlalchemy import or_, select, text
from sqlalchemy.exc import SQLAlchemyError

from ..config import get_settings
from ..deps import DB, CurrentUser
from ..models import Incident, LogUpload, SecurityEvent, ThreatIndicator, utcnow
from ..services import metrics, worker
from ..services.ai.service import provider_health
from ..utils import like_pattern, range_start

router = APIRouter(tags=["dashboard"])
_STARTED = time.monotonic()


@router.get("/dashboard/summary")
def summary(user: CurrentUser, db: DB) -> dict:
    return metrics.dashboard_summary(db, user.workspace_id)


@router.get("/dashboard/timeseries")
def timeseries(user: CurrentUser, db: DB, range: str = Query(default="7d")) -> dict:  # noqa: A002
    range_start(range)
    return metrics.timeseries(db, user.workspace_id, range)


@router.get("/dashboard/severity")
def severity(user: CurrentUser, db: DB, range: str = Query(default="7d")) -> dict:  # noqa: A002
    return {"range": range, "counts": metrics.severity_distribution(db, user.workspace_id, range_start(range))}


@router.get("/dashboard/geo")
def geo(user: CurrentUser, db: DB, range: str = Query(default="7d")) -> dict:  # noqa: A002
    return metrics.geo_activity(db, user.workspace_id, range_start(range))


def _storage_writable(directory: Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / ".health-probe"
        probe.write_bytes(b"ok")
        probe.unlink()
        return True
    except OSError:
        return False


@router.get("/system/health")
def system_health(user: CurrentUser, db: DB) -> dict:
    """Each component is checked live. `status` is operational, degraded, down, idle or demo."""
    components: list[dict] = [{"key": "api", "name": "API", "status": "operational", "detail": f"Up for {int((time.monotonic() - _STARTED) / 60)} min"}]

    started = time.perf_counter()
    try:
        db.execute(text("SELECT 1"))
        latency = round((time.perf_counter() - started) * 1000, 1)
        components.append({"key": "database", "name": "Database", "status": "operational", "detail": f"{db.bind.dialect.name}, {latency} ms"})
    except SQLAlchemyError:
        db.rollback()
        components.append({"key": "database", "name": "Database", "status": "down", "detail": "Query failed"})

    settings = get_settings()
    writable = _storage_writable(settings.upload_dir)
    recent = db.scalars(select(LogUpload).where(LogUpload.workspace_id == user.workspace_id).order_by(LogUpload.created_at.desc()).limit(5)).all()
    failed = sum(1 for u in recent if u.status == "failed")
    if not writable:
        ingestion = {"status": "down", "detail": "Upload storage is not writable"}
    elif recent and failed == len(recent):
        ingestion = {"status": "degraded", "detail": f"Last {failed} uploads failed"}
    elif not recent:
        ingestion = {"status": "idle", "detail": "Ready, no uploads yet"}
    else:
        ingestion = {"status": "operational", "detail": f"{len(recent) - failed} of last {len(recent)} uploads succeeded"}
    components.append({"key": "log_ingestion", "name": "Log ingestion", **ingestion})

    ai = provider_health(db, user.workspace)
    if ai["state"] == "demo":
        ai_row = {"status": "demo", "detail": "No API key set, demonstration mode"}
    elif ai["state"] == "degraded":
        ai_row = {"status": "degraded", "detail": f"{ai['provider']}: last call failed ({ai['last_call']['kind']})"}
    elif ai["state"] == "operational":
        ai_row = {"status": "operational", "detail": f"{ai['provider']}: last call succeeded"}
    else:
        ai_row = {"status": "idle", "detail": f"{ai['provider']} configured, not yet called"}
    components.append({"key": "ai", "name": "AI analysis", **ai_row})

    background = worker.status()
    if background["healthy"]:
        detail = f"{background['queued']} queued, {background['latency_ms']} ms round trip"
        status = "degraded" if background["failed_jobs"] else "operational"
        if background["failed_jobs"]:
            detail += f", {background['failed_jobs']} failed since start"
    else:
        status, detail = "down", "Worker did not respond within 2 seconds"
    components.append({"key": "background", "name": "Background processing", "status": status, "detail": detail})

    states = {c["status"] for c in components}
    overall = "down" if "down" in states else "degraded" if "degraded" in states else "operational"
    return {"overall": overall, "checked_at": utcnow().isoformat(), "components": components, "ai_mode": "demo" if ai["state"] == "demo" else "live",
            "ai_provider": ai["provider"], "ai_model": ai["model"]}


@router.get("/search")
def global_search(user: CurrentUser, db: DB, q: str = Query(min_length=2, max_length=120)) -> dict:
    pattern = like_pattern(q.strip())
    ws = user.workspace_id
    events = db.scalars(select(SecurityEvent).where(SecurityEvent.workspace_id == ws, or_(
        SecurityEvent.ref.ilike(pattern, escape="\\"), SecurityEvent.source_ip.ilike(pattern, escape="\\"), SecurityEvent.destination_ip.ilike(pattern, escape="\\"),
        SecurityEvent.username.ilike(pattern, escape="\\"), SecurityEvent.description.ilike(pattern, escape="\\"),
    )).order_by(SecurityEvent.occurred_at.desc()).limit(6)).all()
    incidents = db.scalars(select(Incident).where(Incident.workspace_id == ws, or_(Incident.ref.ilike(pattern, escape="\\"), Incident.title.ilike(pattern, escape="\\")))
                           .order_by(Incident.updated_at.desc()).limit(5)).unique().all()
    indicators = db.scalars(select(ThreatIndicator).where(ThreatIndicator.workspace_id == ws, ThreatIndicator.value.ilike(pattern, escape="\\")).limit(5)).all()
    uploads = db.scalars(select(LogUpload).where(LogUpload.workspace_id == ws, LogUpload.filename.ilike(pattern, escape="\\")).order_by(LogUpload.created_at.desc()).limit(4)).all()
    return {
        "events": [{"id": e.id, "ref": e.ref, "description": e.description[:120], "severity": e.severity, "is_demo": e.is_demo} for e in events],
        "incidents": [{"id": i.id, "ref": i.ref, "title": i.title, "severity": i.severity, "status": i.status, "is_demo": i.is_demo} for i in incidents],
        "indicators": [{"id": i.id, "value": i.value[:120], "indicator_type": i.indicator_type, "risk_level": i.risk_level, "is_demo": i.is_demo} for i in indicators],
        "uploads": [{"id": u.id, "filename": u.filename, "status": u.status, "is_demo": u.is_demo} for u in uploads],
    }


@router.get("/notifications")
def notifications(user: CurrentUser, db: DB) -> dict:
    """Derived from real workspace records, with read state kept per user."""
    ws = user.workspace_id
    items: list[dict] = []
    for event in db.scalars(select(SecurityEvent).where(SecurityEvent.workspace_id == ws, SecurityEvent.severity.in_(("critical", "high")), SecurityEvent.status == "new")
                            .order_by(SecurityEvent.occurred_at.desc()).limit(8)).all():
        items.append({"id": f"event-{event.id}", "kind": "event", "severity": event.severity, "title": f"{event.severity.title()} event {event.ref}", "body": event.description[:110],
                      "at": event.occurred_at.isoformat(), "link": f"/monitoring?event={event.id}", "is_demo": event.is_demo})
    for incident in db.scalars(select(Incident).where(Incident.workspace_id == ws, Incident.assignee_id == user.id, Incident.status.in_(metrics.OPEN_INCIDENT))
                               .order_by(Incident.updated_at.desc()).limit(5)).unique().all():
        items.append({"id": f"incident-{incident.id}", "kind": "incident", "severity": incident.severity, "title": f"Assigned to you: {incident.ref}", "body": incident.title,
                      "at": incident.updated_at.isoformat(), "link": f"/incidents/{incident.id}", "is_demo": incident.is_demo})
    for upload in db.scalars(select(LogUpload).where(LogUpload.workspace_id == ws, LogUpload.status.in_(("completed", "failed"))).order_by(LogUpload.created_at.desc()).limit(4)).all():
        items.append({"id": f"upload-{upload.id}", "kind": "upload", "severity": "high" if upload.status == "failed" else "info", "title": f"Log analysis {upload.status}", "body": upload.filename,
                      "at": (upload.completed_at or upload.updated_at).isoformat(), "link": f"/logs/{upload.id}", "is_demo": upload.is_demo})
    items.sort(key=lambda item: item["at"], reverse=True)
    read_at = user.notifications_read_at.isoformat() if user.notifications_read_at else None
    for item in items:
        item["unread"] = read_at is None or item["at"] > read_at
    return {"items": items[:15], "unread": sum(1 for item in items[:15] if item["unread"])}


@router.post("/notifications/read", status_code=204)
def mark_read(user: CurrentUser, db: DB) -> Response:
    user.notifications_read_at = utcnow()
    db.commit()
    return Response(status_code=204)
