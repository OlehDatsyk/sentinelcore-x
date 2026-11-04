"""Report content builders and PDF/CSV renderers.

A report is a stored snapshot computed only from workspace records. Empty data produces a statement
that there was no data, not filler. Text is rule-generated, so no AI service is needed.
"""
from __future__ import annotations

import io
from collections import Counter
from datetime import timedelta
from xml.sax.saxutils import escape  # nosec B406 - used to escape output, never parses XML

from fastapi import HTTPException
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    AIAnalysisResult,
    Asset,
    AuditLog,
    Incident,
    IndicatorLookup,
    LogUpload,
    SecurityEvent,
    ThreatIndicator,
    Workspace,
    utcnow,
)
from ..utils import owned_or_404, to_csv
from .logparser import is_internal_ip
from .metrics import severity_counts

SEVERITIES = ("critical", "high", "medium", "low", "info")
TITLES = {
    "security_overview": "Security Overview",
    "threat_analysis": "Threat Analysis",
    "log_analysis": "Log Analysis",
    "incident_investigation": "Incident Investigation",
    "activity_summary": "Security Activity Summary",
}
BASE_LIMITATIONS = [
    "Findings reflect only the data available to this workspace. Activity not logged or ingested is not visible.",
    "Severity ratings come from source systems and platform rules. They have not been independently validated unless stated.",
]
DEMO_LIMITATION = "This report contains synthetic demonstration data. Records marked DEMO do not describe real security activity and must not be used for decisions."


def _event_row(event: SecurityEvent) -> dict:
    return {"ref": event.ref, "time": event.occurred_at.isoformat(), "severity": event.severity, "type": event.event_type, "source_ip": event.source_ip,
            "destination_ip": event.destination_ip, "status": event.status, "description": event.description[:300], "demo": event.is_demo}


def _events_in_range(db: Session, workspace_id: str, days: int) -> list[SecurityEvent]:
    start = utcnow() - timedelta(days=days)
    return list(db.scalars(select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id, SecurityEvent.occurred_at >= start)
                           .order_by(SecurityEvent.occurred_at.desc())).all())


def _top_events(events: list[SecurityEvent], limit: int = 15) -> list[dict]:
    rank = {severity: index for index, severity in enumerate(SEVERITIES)}
    open_first = sorted(events, key=lambda e: (rank[e.severity], e.status not in {"new", "investigating"}))
    return [_event_row(e) for e in open_first[:limit]]


def _section(title: str, items: list[str]) -> dict:
    return {"title": title, "items": items}


def _build_overview(db: Session, ws: Workspace, days: int) -> dict:
    events = _events_in_range(db, ws.id, days)
    counts = severity_counts(events)
    open_events = [e for e in events if e.status in {"new", "investigating"}]
    incidents = db.scalars(select(Incident).where(Incident.workspace_id == ws.id)).unique().all()
    open_incidents = [i for i in incidents if i.status in {"new", "investigating", "contained"}]
    assets = db.scalars(select(Asset).where(Asset.workspace_id == ws.id)).all()
    categories = Counter(e.category for e in events).most_common(6)
    if events:
        summary = (f"Over the last {days} days this workspace recorded {len(events):,} security events, including {counts['critical']} critical and {counts['high']} high severity. "
                   f"{len(open_events):,} events remain open, and {len(open_incidents)} incidents are active. {len(assets)} assets are in the inventory.")
    else:
        summary = f"No security events were recorded in the last {days} days. This may reflect a quiet period or missing log sources; it does not show that no activity occurred."
    findings = [f"{name}: {count:,} events" for name, count in categories]
    findings += [f"Active incident {i.ref}: {i.title} ({i.severity}, {i.status})" for i in open_incidents[:6]]
    recommendations = []
    if counts["critical"]:
        recommendations.append("Triage all open critical events first and confirm each has an owner.")
    if len(open_events) > 50:
        recommendations.append("Review alert tuning: a large open backlog makes important signals easier to miss.")
    if open_incidents:
        recommendations.append("Review active incidents for stalled investigations and missing assignees.")
    if not assets:
        recommendations.append("Add assets to the inventory so risk scoring can account for system criticality.")
    recommendations = recommendations or ["Continue monitoring and confirm that all expected log sources are reporting."]
    return {"executive_summary": summary, "technical_findings": findings or ["No events to analyse."], "severity_breakdown": counts,
            "evidence": _top_events(events), "recommendations": recommendations, "contains_demo": any(e.is_demo for e in events) or any(i.is_demo for i in incidents)}


def _build_threat(db: Session, ws: Workspace, days: int) -> dict:
    events = _events_in_range(db, ws.id, days)
    external = Counter(e.source_ip for e in events if e.source_ip and not is_internal_ip(e.source_ip))
    indicators = db.scalars(select(ThreatIndicator).where(ThreatIndicator.workspace_id == ws.id)).all()
    risky = [i for i in indicators if i.risk_level in {"critical", "high"}]
    lookups = db.scalars(select(IndicatorLookup).where(IndicatorLookup.workspace_id == ws.id, IndicatorLookup.created_at >= utcnow() - timedelta(days=days))).all()
    live = [lookup for lookup in lookups if lookup.mode == "live"]
    counts = severity_counts(events)
    summary = (f"This report covers {len(events):,} events over {days} days, with {len(external)} distinct external source addresses. "
               f"The indicator database holds {len(indicators)} indicators, {len(risky)} of them high or critical. {len(lookups)} indicator lookups ran in this period, "
               f"{len(live)} of which used a live external provider.")
    findings = [f"External source {ip}: {count:,} events" for ip, count in external.most_common(10)]
    findings += [f"{i.indicator_type.upper()} {i.value} rated {i.risk_level} ({'SAMPLE: ' if i.is_demo else ''}source: {i.source})" for i in risky[:10]]
    recommendations = ["Validate high-risk indicators against your own telemetry before blocking them."]
    if not live:
        recommendations.append("Configure VirusTotal or AbuseIPDB to enrich indicators with verified external data.")
    if external:
        recommendations.append(f"Review activity from the most active external source, {external.most_common(1)[0][0]}.")
    evidence_events = [e for e in events if e.source_ip in dict(external.most_common(10)) and e.severity in {"critical", "high"}]
    return {"executive_summary": summary, "technical_findings": findings or ["No external activity or indicators to report."], "severity_breakdown": counts,
            "evidence": _top_events(evidence_events), "recommendations": recommendations,
            "extra_limitations": ["Addresses and indicators are not attributed to any actor. External reputation data, where present, reflects each provider's view at lookup time."],
            "contains_demo": any(e.is_demo for e in events) or any(i.is_demo for i in indicators)}


def _build_log(db: Session, ws: Workspace, upload_id: str | None) -> dict:
    if not upload_id:
        raise HTTPException(status_code=422, detail="Choose a log upload for this report.")
    upload: LogUpload = owned_or_404(db, LogUpload, upload_id, ws.id, "Log upload")
    if upload.result is None:
        raise HTTPException(status_code=409, detail="This upload has no completed analysis.")
    result = upload.result
    period = f"from {result.first_event_at:%Y-%m-%d %H:%M} to {result.last_event_at:%Y-%m-%d %H:%M} UTC" if result.first_event_at and result.last_event_at else "with no usable timestamps"
    summary = (f"{upload.filename} ({upload.detected_format} format) contains {result.total_records:,} records {period}. Detection rules flagged {result.suspicious_records:,} records "
               f"and produced {len(result.findings)} findings. {result.auth_failures:,} authentication failures were recorded.")
    ai_result = db.scalar(select(AIAnalysisResult).where(AIAnalysisResult.workspace_id == ws.id, AIAnalysisResult.subject_type == "upload", AIAnalysisResult.subject_id == upload.id)
                          .order_by(AIAnalysisResult.created_at.desc()))
    findings = [f"[{f['severity'].upper()}] {f['title']}: {f['description']}" for f in result.findings]
    evidence = [{"ref": f"line {s['line']}", "time": f.get("first_seen"), "severity": f["severity"], "type": f["id"][:40], "source_ip": f.get("source_ip"), "destination_ip": None,
                 "status": f["classification"], "description": s["text"][:300], "demo": upload.is_demo} for f in result.findings[:10] for s in f["samples"][:2]]
    sections = []
    extra = ["Timestamps without a timezone are read as UTC. Syslog lines have no year, so the current year is assumed.",
             "Detections are threshold-based signatures. They indicate activity worth reviewing, not confirmed attacks."]
    if ai_result:
        label = "AI analysis" if ai_result.mode == "live" else "Rule-based summary (demonstration mode, no AI model used)"
        sections.append(_section(f"{label}: {ai_result.provider}/{ai_result.model}" if ai_result.mode == "live" else label, [ai_result.content.get("summary", "")]))
        sections.append(_section("Unverified hypotheses", ai_result.content.get("unverified_hypotheses", [])))
        extra.append(ai_result.content.get("limitations", ""))
    return {"executive_summary": summary, "technical_findings": findings or ["No detection rule matched this file."], "severity_breakdown": result.severity_distribution,
            "evidence": evidence, "recommendations": list(dict.fromkeys(f["recommendation"] for f in result.findings))[:10] or ["No specific actions arise from this file."],
            "sections": sections, "extra_limitations": extra, "contains_demo": upload.is_demo}


def _build_incident(db: Session, ws: Workspace, incident_id: str | None) -> dict:
    if not incident_id:
        raise HTTPException(status_code=422, detail="Choose an incident for this report.")
    incident: Incident = owned_or_404(db, Incident, incident_id, ws.id, "Incident")
    counts = severity_counts(incident.events)
    assignee = incident.assignee.full_name if incident.assignee else "unassigned"
    summary = f"Incident {incident.ref}, \"{incident.title}\", is rated {incident.severity} with status {incident.status} and is {'assigned to ' + assignee if incident.assignee else 'unassigned'}. {len(incident.events)} events are linked."
    sections = [
        _section("Description", [incident.description or "No description recorded."]),
        _section("Investigation notes", [f"{n.created_at:%Y-%m-%d %H:%M} UTC, {n.author.full_name if n.author else 'Former user'}: {n.body}" for n in reversed(incident.notes)] or ["No notes recorded."]),
        _section("Activity timeline", [f"{a.created_at:%Y-%m-%d %H:%M} UTC: {a.detail}" for a in reversed(incident.activity)]),
    ]
    findings = [f"{e.ref} [{e.severity}] {e.description[:200]}" for e in incident.events[:20]] or ["No events linked to this incident."]
    recommendations = {
        "new": ["Assign an owner and begin triage.", "Link related events and record initial findings."],
        "investigating": ["Confirm scope and affected systems.", "Record evidence for each conclusion in investigation notes."],
        "contained": ["Verify containment has held, then plan eradication and recovery."],
        "resolved": ["Hold a post-incident review and record lessons learned."],
        "closed": ["No further action is recorded. Reopen if new evidence appears."],
    }[incident.status]
    return {"executive_summary": summary, "technical_findings": findings, "severity_breakdown": counts, "evidence": [_event_row(e) for e in incident.events[:25]],
            "recommendations": recommendations, "sections": sections, "extra_limitations": ["Conclusions in investigation notes are the assigned analyst's and were not generated by the platform."],
            "contains_demo": incident.is_demo or any(e.is_demo for e in incident.events)}


def _build_activity(db: Session, ws: Workspace, days: int) -> dict:
    events = _events_in_range(db, ws.id, days)
    counts = severity_counts(events)
    statuses = Counter(e.status for e in events)
    per_day = Counter(e.occurred_at.strftime("%Y-%m-%d") for e in events)
    audit_rows = db.scalars(select(AuditLog).where(AuditLog.workspace_id == ws.id, AuditLog.created_at >= utcnow() - timedelta(days=days))).all()
    actions = Counter(a.action for a in audit_rows)
    resolved = statuses["resolved"] + statuses["false_positive"]
    rate = round(100 * resolved / len(events)) if events else 0
    summary = (f"{len(events):,} events were recorded over {days} days, and {rate}% are resolved or marked false positive. "
               + (f"The busiest day was {per_day.most_common(1)[0][0]} with {per_day.most_common(1)[0][1]:,} events." if per_day else "No activity was recorded."))
    findings = [f"Status {status.replace('_', ' ')}: {count:,}" for status, count in statuses.most_common()]
    findings += [f"{name}: {count:,}" for name, count in Counter(e.event_type for e in events).most_common(8)]
    sections = [_section("Platform activity (audit log)", [f"{name}: {count}" for name, count in actions.most_common(10)] or ["No audited actions in this period."])]
    return {"executive_summary": summary, "technical_findings": findings or ["No events to summarise."], "severity_breakdown": counts, "evidence": _top_events(events, 10),
            "recommendations": ["Compare these volumes with previous periods to spot changes in activity.", "Close out resolved events so the open backlog stays meaningful."],
            "sections": sections, "contains_demo": any(e.is_demo for e in events)}


def build_report(db: Session, workspace: Workspace, report_type: str, title: str | None, days: int, incident_id: str | None, upload_id: str | None) -> tuple[str, dict, bool]:
    if report_type == "security_overview":
        body = _build_overview(db, workspace, days)
    elif report_type == "threat_analysis":
        body = _build_threat(db, workspace, days)
    elif report_type == "log_analysis":
        body = _build_log(db, workspace, upload_id)
    elif report_type == "incident_investigation":
        body = _build_incident(db, workspace, incident_id)
    else:
        body = _build_activity(db, workspace, days)
    contains_demo = body.pop("contains_demo")
    limitations = [*BASE_LIMITATIONS, *body.pop("extra_limitations", [])]
    if contains_demo:
        limitations.insert(0, DEMO_LIMITATION)
    final_title = title or f"{TITLES[report_type]} Report"
    content = {"workspace": workspace.name, "title": final_title, "report_type": report_type, "generated_at": utcnow().isoformat(), "period_days": days,
               "sections": body.pop("sections", []), "limitations": [item for item in limitations if item], **body}
    return final_title, content, contains_demo


# ---------------------------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------------------------
NAVY = colors.HexColor("#0B1220")
BLUE = colors.HexColor("#2563EB")
INK = colors.HexColor("#111827")
MUTED = colors.HexColor("#5B6678")
RULE = colors.HexColor("#D8DEE8")
TINT = colors.HexColor("#F3F5F9")
SEV_COLORS = {"critical": "#DC2626", "high": "#EA580C", "medium": "#D97706", "low": "#2563EB", "info": "#64748B"}

_styles = {
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=14, textColor=INK, alignment=TA_LEFT),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12, leading=16, textColor=NAVY, spaceBefore=12, spaceAfter=5),
    "item": ParagraphStyle("item", fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK, leftIndent=10, bulletIndent=0, spaceAfter=3),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=7.5, leading=9.5, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=7.5, leading=9.5, textColor=colors.white),
    "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=NAVY, spaceAfter=3),
    "meta": ParagraphStyle("meta", fontName="Helvetica", fontSize=9, leading=13, textColor=MUTED),
}


def _p(text: object, style: str = "body") -> Paragraph:
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), _styles[style])


def _bullets(items: list[str]) -> list[Paragraph]:
    return [Paragraph(escape(str(item)), _styles["item"], bulletText="•") for item in items]


def _severity_table(breakdown: dict[str, int]) -> Table:
    total = sum(breakdown.values()) or 1
    width = 90 * mm
    rows = [[_p("Severity", "cellb"), _p("Records", "cellb"), _p("Share", "cellb"), ""]]
    style = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("LINEBELOW", (0, 1), (-1, -1), 0.25, RULE), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    for severity in SEVERITIES:
        count = int(breakdown.get(severity, 0))
        bar_width = max(width * count / total, 0.5)
        bar = Table([[""]], colWidths=[bar_width], rowHeights=[3.2 * mm])
        bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SEV_COLORS[severity]))]))
        rows.append([_p("Informational" if severity == "info" else severity.title(), "cell"), _p(f"{count:,}", "cell"), _p(f"{100 * count / total:.1f}%", "cell"), bar])
    table = Table(rows, colWidths=[26 * mm, 18 * mm, 16 * mm, width + 4 * mm], hAlign="LEFT")
    table.setStyle(TableStyle(style))
    return table


def _evidence_table(rows: list[dict]) -> Table:
    data = [[_p(label, "cellb") for label in ("Reference", "Severity", "Source", "Status", "Detail")]]
    for row in rows:
        demo = "DEMO " if row.get("demo") else ""
        data.append([_p(f"{demo}{row.get('ref')}", "cell"), _p(row.get("severity"), "cell"), _p(row.get("source_ip") or "n/a", "cell"),
                     _p(str(row.get("status") or "").replace("_", " "), "cell"), _p(row.get("description"), "cell")])
    table = Table(data, colWidths=[28 * mm, 15 * mm, 25 * mm, 20 * mm, 86 * mm], repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("LINEBELOW", (0, 1), (-1, -1), 0.25, RULE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, TINT]), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return table


def render_pdf(content: dict, contains_demo: bool) -> bytes:
    buffer = io.BytesIO()
    generated = content["generated_at"][:16].replace("T", " ") + " UTC"

    def decorate(canvas, doc) -> None:
        canvas.saveState()
        page_width, page_height = A4
        canvas.setFillColor(NAVY)
        canvas.rect(0, page_height - 13 * mm, page_width, 13 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 9)
        canvas.drawString(18 * mm, page_height - 8.3 * mm, "SentinelCore AI")
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(page_width - 18 * mm, page_height - 8.3 * mm, content["workspace"][:60])
        if contains_demo:
            canvas.setFillColor(colors.HexColor("#B91C1C"))
            canvas.rect(0, page_height - 19 * mm, page_width, 6 * mm, stroke=0, fill=1)
            canvas.setFillColor(colors.white)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.drawCentredString(page_width / 2, page_height - 17 * mm, "CONTAINS SYNTHETIC DEMONSTRATION DATA: NOT REAL SECURITY ACTIVITY")
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(18 * mm, 10 * mm, f"Confidential. Generated {generated}")
        canvas.drawRightString(page_width - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=26 * mm, bottomMargin=17 * mm,
                                 title=content["title"], author="SentinelCore AI", subject=TITLES.get(content["report_type"], "Security report"))
    story: list = [_p(content["title"], "title"), _p(f"{content['workspace']}  |  {TITLES.get(content['report_type'], '')}  |  Generated {generated}", "meta"), Spacer(1, 8),
                   _p("Executive summary", "h2"), _p(content["executive_summary"]),
                   KeepTogether([_p("Severity breakdown", "h2"), _severity_table(content["severity_breakdown"])])]
    story += [_p("Technical findings", "h2"), *_bullets(content["technical_findings"])]
    for section in content.get("sections", []):
        if section["items"]:
            story += [_p(section["title"], "h2"), *_bullets(section["items"])]
    story += [_p("Recommendations", "h2"), *_bullets(content["recommendations"])]
    if content.get("evidence"):
        story += [PageBreak() if len(content["technical_findings"]) > 18 else Spacer(1, 4), _p("Evidence", "h2"), _evidence_table(content["evidence"])]
    story += [KeepTogether([_p("Limitations", "h2"), *_bullets(content["limitations"])])]
    document.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return buffer.getvalue()


def render_csv(content: dict) -> str:
    rows: list[list[object]] = [
        ["report", "workspace", content["workspace"], "", "", "", "", ""],
        ["report", "title", content["title"], "", "", "", "", ""],
        ["report", "generated_at", content["generated_at"], "", "", "", "", ""],
        ["summary", "executive_summary", content["executive_summary"], "", "", "", "", ""],
    ]
    rows += [["severity", severity, content["severity_breakdown"].get(severity, 0), "", "", "", "", ""] for severity in SEVERITIES]
    rows += [["finding", "", item, "", "", "", "", ""] for item in content["technical_findings"]]
    rows += [["recommendation", "", item, "", "", "", "", ""] for item in content["recommendations"]]
    rows += [["limitation", "", item, "", "", "", "", ""] for item in content["limitations"]]
    for row in content.get("evidence", []):
        rows.append(["evidence", row.get("ref"), row.get("description"), row.get("severity"), row.get("source_ip"), row.get("destination_ip"), row.get("status"),
                     "synthetic demo" if row.get("demo") else "workspace record"])
    return to_csv(["section", "key", "value", "severity", "source_ip", "destination_ip", "status", "data_origin"], rows)
