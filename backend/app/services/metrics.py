"""Dashboard calculations and the rule-based event risk assessment."""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Asset, Incident, SecurityEvent, ThreatIndicator, utcnow

SEVERITIES = ("critical", "high", "medium", "low", "info")
OPEN_EVENT = ("new", "investigating")
OPEN_INCIDENT = ("new", "investigating", "contained")
_BASE_POINTS = {"critical": 70, "high": 50, "medium": 30, "low": 15, "info": 5}


def severity_counts(events: Iterable[SecurityEvent]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    for event in events:
        counts[event.severity] += 1
    return counts


def _count(db: Session, *conditions) -> int:
    return db.scalar(select(func.count()).select_from(SecurityEvent).where(*conditions)) or 0


def _trend(current: float, previous: float) -> dict:
    change = None if previous == 0 else round(100 * (current - previous) / previous, 1)
    return {"current": current, "previous": previous, "change_pct": change}


def _score(db: Session, workspace_id: str, end: datetime) -> dict:
    """Transparent posture score: 100 minus capped penalties. It is an indicator, not a certification."""
    start = end - timedelta(days=7)
    rows = db.execute(select(SecurityEvent.severity, func.count()).where(
        SecurityEvent.workspace_id == workspace_id, SecurityEvent.status.in_(OPEN_EVENT),
        SecurityEvent.occurred_at >= start, SecurityEvent.occurred_at < end).group_by(SecurityEvent.severity)).all()
    open_events = {severity: count for severity, count in rows}
    incidents = db.execute(select(Incident.severity, func.count()).where(
        Incident.workspace_id == workspace_id, Incident.status.in_(OPEN_INCIDENT), Incident.created_at < end).group_by(Incident.severity)).all()
    open_incidents = {severity: count for severity, count in incidents}
    factors = [
        {"label": "Open critical events (last 7 days)", "value": open_events.get("critical", 0), "penalty": min(25, open_events.get("critical", 0) * 5)},
        {"label": "Open high severity events (last 7 days)", "value": open_events.get("high", 0), "penalty": min(20, open_events.get("high", 0) * 1)},
        {"label": "Open medium severity events (last 7 days)", "value": open_events.get("medium", 0), "penalty": min(10, round(open_events.get("medium", 0) * 0.2))},
        {"label": "Active critical incidents", "value": open_incidents.get("critical", 0), "penalty": min(20, open_incidents.get("critical", 0) * 10)},
        {"label": "Active high severity incidents", "value": open_incidents.get("high", 0), "penalty": min(15, open_incidents.get("high", 0) * 5)},
    ]
    return {"score": max(0, 100 - sum(f["penalty"] for f in factors)), "factors": factors}


def dashboard_summary(db: Session, workspace_id: str) -> dict:
    now = utcnow()
    week = now - timedelta(days=7)
    prior = now - timedelta(days=14)
    in_ws = SecurityEvent.workspace_id == workspace_id
    total_now = _count(db, in_ws, SecurityEvent.occurred_at >= week)
    total_prev = _count(db, in_ws, SecurityEvent.occurred_at >= prior, SecurityEvent.occurred_at < week)
    high_sev = SecurityEvent.severity.in_(("critical", "high"))
    active_now = _count(db, in_ws, high_sev, SecurityEvent.status.in_(OPEN_EVENT), SecurityEvent.occurred_at >= week)
    active_prev = _count(db, in_ws, high_sev, SecurityEvent.status.in_(OPEN_EVENT), SecurityEvent.occurred_at >= prior, SecurityEvent.occurred_at < week)
    incident_in_ws = Incident.workspace_id == workspace_id
    critical_open = db.scalar(select(func.count()).select_from(Incident).where(incident_in_ws, Incident.severity.in_(("critical", "high")), Incident.status.in_(OPEN_INCIDENT))) or 0
    critical_new = db.scalar(select(func.count()).select_from(Incident).where(incident_in_ws, Incident.severity.in_(("critical", "high")), Incident.created_at >= week)) or 0
    assets = db.scalar(select(func.count()).select_from(Asset).where(Asset.workspace_id == workspace_id)) or 0
    critical_assets = db.scalar(select(func.count()).select_from(Asset).where(Asset.workspace_id == workspace_id, Asset.criticality == "critical")) or 0
    score_now = _score(db, workspace_id, now)
    score_prev = _score(db, workspace_id, week)
    has_demo = (db.scalar(select(func.count()).select_from(SecurityEvent).where(in_ws, SecurityEvent.is_demo.is_(True))) or 0) > 0
    return {
        "total_events": _trend(total_now, total_prev),
        "active_threats": _trend(active_now, active_prev),
        "critical_incidents": {"current": critical_open, "new_this_week": critical_new},
        "protected_assets": {"current": assets, "critical": critical_assets},
        "security_score": {**_trend(score_now["score"], score_prev["score"]), "factors": score_now["factors"]},
        "contains_demo": has_demo,
    }


def timeseries(db: Session, workspace_id: str, range_key: str) -> dict:
    """Aggregated in Python so behaviour is identical on SQLite and PostgreSQL."""
    now = utcnow()
    span, step = {"24h": (timedelta(hours=24), 3600), "7d": (timedelta(days=7), 6 * 3600), "30d": (timedelta(days=30), 86400)}[range_key]
    first_edge = int((now - span).timestamp()) // step * step
    last_edge = int(now.timestamp()) // step * step
    buckets: dict[int, dict] = {edge: {"ts": edge, **dict.fromkeys(SEVERITIES, 0)} for edge in range(first_edge, last_edge + step, step)}
    rows = db.execute(select(SecurityEvent.occurred_at, SecurityEvent.severity).where(
        SecurityEvent.workspace_id == workspace_id, SecurityEvent.occurred_at >= now - span)).all()
    for occurred_at, severity in rows:
        edge = int(occurred_at.timestamp()) // step * step
        if edge in buckets:
            buckets[edge][severity] += 1
    return {"range": range_key, "step_seconds": step, "points": list(buckets.values())}


def severity_distribution(db: Session, workspace_id: str, start: datetime) -> dict[str, int]:
    rows = db.execute(select(SecurityEvent.severity, func.count()).where(
        SecurityEvent.workspace_id == workspace_id, SecurityEvent.occurred_at >= start).group_by(SecurityEvent.severity)).all()
    return {**dict.fromkeys(SEVERITIES, 0), **{severity: count for severity, count in rows}}


def geo_activity(db: Session, workspace_id: str, start: datetime) -> dict:
    rows = db.execute(select(SecurityEvent.country_code, SecurityEvent.is_demo, SecurityEvent.severity, func.count()).where(
        SecurityEvent.workspace_id == workspace_id, SecurityEvent.occurred_at >= start)
        .group_by(SecurityEvent.country_code, SecurityEvent.is_demo, SecurityEvent.severity)).all()
    countries: dict[str, dict] = {}
    without_geo = 0
    any_demo = False
    for code, is_demo, severity, count in rows:
        if not code:
            without_geo += count
            continue
        any_demo = any_demo or is_demo
        item = countries.setdefault(code.upper(), {"country_code": code.upper(), "events": 0, "high_severity": 0, "demo": False})
        item["events"] += count
        item["high_severity"] += count if severity in {"critical", "high"} else 0
        item["demo"] = item["demo"] or is_demo
    return {"countries": sorted(countries.values(), key=lambda c: c["events"], reverse=True), "events_without_location": without_geo, "contains_demo": any_demo}


def risk_assessment(db: Session, event: SecurityEvent, related_count: int) -> dict:
    """Additive and explainable, so an analyst can see exactly why an event scored as it did."""
    factors = [{"label": f"Severity reported as {event.severity}", "points": _BASE_POINTS[event.severity]}]
    if related_count >= 10:
        factors.append({"label": f"{related_count} related events share an address or account", "points": 10})
    elif related_count >= 3:
        factors.append({"label": f"{related_count} related events share an address or account", "points": 5})
    addresses = [ip for ip in (event.source_ip, event.destination_ip) if ip]
    if addresses:
        matched = db.scalars(select(Asset).where(Asset.workspace_id == event.workspace_id, Asset.ip_address.in_(addresses))).all()
        asset = min(matched, key=lambda a: ("critical", "high", "medium", "low").index(a.criticality), default=None)
        if asset is not None and asset.criticality in {"critical", "high"}:
            factors.append({"label": f"Involves {asset.criticality} asset {asset.name}", "points": 15 if asset.criticality == "critical" else 8})
        indicator = db.scalar(select(ThreatIndicator).where(ThreatIndicator.workspace_id == event.workspace_id, ThreatIndicator.indicator_type == "ip",
                                                            ThreatIndicator.value.in_(addresses), ThreatIndicator.risk_level.in_(("critical", "high"))))
        if indicator is not None:
            label = "sample indicator record" if indicator.is_demo else "indicator database"
            factors.append({"label": f"{indicator.value} is listed as {indicator.risk_level} risk ({label})", "points": 15})
    score = min(100, sum(f["points"] for f in factors))
    level = "critical" if score >= 85 else "high" if score >= 60 else "medium" if score >= 35 else "low" if score >= 15 else "info"
    return {"score": score, "level": level, "factors": factors, "method": "Rule-based score from severity, related activity, asset criticality and indicator matches."}


_NEXT_STEPS = {
    "Authentication": ["Confirm with the account owner whether this activity was expected.", "Review other logins for this account and source address.", "Reset credentials and revoke sessions if the activity cannot be confirmed."],
    "Network": ["Check whether the source is an authorised scanner or known system.", "Review firewall rules for the targeted ports.", "Look for allowed connections from the same source."],
    "Web Application": ["Check response codes and application logs for the matching requests.", "Confirm WAF and input validation coverage on the targeted path."],
    "Malware": ["Check the disposition in the endpoint tool.", "Isolate the host if the threat was not remediated.", "Search other hosts for the same indicators."],
    "Privilege Use": ["Compare the command with expected administrative activity.", "Confirm a change ticket or approval exists."],
    "Data Movement": ["Establish what data moved and whether it was authorised.", "Capture flow records for the destination before they age out."],
    "Configuration": ["Confirm the change was approved.", "Review whether it widens exposure."],
    "Email": ["Search for the same sender or link in other mailboxes.", "Confirm whether any recipient interacted with the message."],
}


def next_steps(event: SecurityEvent) -> list[str]:
    return _NEXT_STEPS.get(event.category, ["Review the evidence and related events.", "Link this event to an incident if it needs follow-up."])

