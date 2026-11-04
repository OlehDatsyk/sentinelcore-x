"""Synthetic demonstration data. Every row is marked is_demo and every address is reserved
(RFC 5737 public-looking ranges, RFC 1918 internal). Countries are illustrative labels only."""
from __future__ import annotations

import hashlib
import logging
import random
from datetime import datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from ..config import get_settings
from ..database import session_scope
from ..models import (
    AIAnalysisResult,
    AIConversation,
    AIMessage,
    Asset,
    Incident,
    IncidentActivity,
    IncidentEvent,
    IncidentNote,
    IndicatorLookup,
    LogAnalysisResult,
    LogUpload,
    SecurityEvent,
    ThreatIndicator,
    User,
    Workspace,
    utcnow,
)
from ..security import hash_password, new_token
from . import sample_logs
from .ai import demo as ai_demo
from .ai.context import build_context, upload_dict
from .detections import analyse
from .intel import SAMPLE_INTEL
from .logparser import parse_log

logger = logging.getLogger("sentinelcore.seed")

EXTERNAL_SOURCES: list[tuple[str, str]] = [
    ("203.0.113.45", "RU"), ("203.0.113.12", "CN"), ("203.0.113.87", "CN"), ("203.0.113.130", "BR"), ("203.0.113.201", "IN"),
    ("198.51.100.23", "NL"), ("198.51.100.88", "US"), ("198.51.100.140", "VN"), ("198.51.100.77", "DE"), ("198.51.100.199", "UA"),
    ("192.0.2.77", "RO"), ("192.0.2.14", "KR"), ("192.0.2.130", "ID"), ("192.0.2.201", "TR"), ("192.0.2.45", "GB"),
]
ASSETS = [
    ("bastion-01", "server", "10.20.1.5", "critical", "Infrastructure"), ("dc-01", "server", "10.20.1.10", "critical", "Identity"),
    ("dc-02", "server", "10.20.1.11", "critical", "Identity"), ("erp-db-01", "database", "10.20.2.20", "critical", "Finance IT"),
    ("customer-db-01", "database", "10.20.2.21", "critical", "Platform"), ("portal-web-01", "application", "10.20.2.9", "high", "Platform"),
    ("portal-web-02", "application", "10.20.2.10", "high", "Platform"), ("api-gw-01", "application", "10.20.2.30", "high", "Platform"),
    ("vpn-gw-01", "network", "10.20.0.2", "critical", "Network"), ("fw-edge-01", "network", "10.20.0.1", "critical", "Network"),
    ("fw-edge-02", "network", "10.20.0.3", "high", "Network"), ("mail-relay-01", "server", "10.20.2.40", "high", "Infrastructure"),
    ("file-srv-01", "server", "10.20.2.50", "high", "Infrastructure"), ("backup-01", "server", "10.20.2.60", "high", "Infrastructure"),
    ("k8s-node-01", "cloud", "10.20.5.11", "medium", "Platform"), ("k8s-node-02", "cloud", "10.20.5.12", "medium", "Platform"),
    ("k8s-node-03", "cloud", "10.20.5.13", "medium", "Platform"), ("ci-runner-01", "server", "10.20.5.30", "medium", "Engineering"),
]
for index in range(10):
    ASSETS.append((f"wks-{101 + index}", "workstation", f"10.20.6.{10 + index}", "low" if index % 3 else "medium", "Employee IT"))

_TEMPLATES: list[dict] = [
    {"category": "Authentication", "type": "auth.failure", "source": "Linux auth logs", "external": True, "sev": ("low", "low", "medium"), "text": "Failed SSH login for {user} from {src}", "weight": 18},
    {"category": "Authentication", "type": "auth.success", "source": "Identity provider", "external": False, "sev": ("info",), "text": "User {user} signed in from {src}", "weight": 22},
    {"category": "Authentication", "type": "auth.mfa_denied", "source": "Identity provider", "external": True, "sev": ("medium", "high"), "text": "MFA challenge denied for {user} from {src}", "weight": 4},
    {"category": "Network", "type": "network.denied", "source": "fw-edge-01", "external": True, "sev": ("info", "low", "low"), "text": "Firewall denied TCP/{port} from {src} to {dst}", "weight": 20},
    {"category": "Network", "type": "network.port_scan", "source": "Network IDS", "external": True, "sev": ("medium", "medium", "high"), "text": "Probe pattern across multiple ports from {src} toward {dst}", "weight": 6},
    {"category": "Web Application", "type": "web.attack_pattern", "source": "Web application firewall", "external": True, "sev": ("medium", "high"), "text": "WAF rule matched a SQL injection pattern from {src} on /search", "weight": 6},
    {"category": "Web Application", "type": "web.server_error", "source": "portal-web-01", "external": False, "sev": ("info", "low"), "text": "Elevated HTTP 5xx responses from portal-web-01 for client {src}", "weight": 6},
    {"category": "Malware", "type": "malware.detected", "source": "Endpoint protection", "external": False, "sev": ("medium", "high", "critical"), "text": "Endpoint protection quarantined a suspicious file on {dst}", "weight": 3},
    {"category": "Privilege Use", "type": "privilege.use", "source": "Linux auth logs", "external": False, "sev": ("info", "low", "medium"), "text": "Privileged command run by {user} on {dst}", "weight": 8},
    {"category": "Data Movement", "type": "data.large_transfer", "source": "Network flow monitor", "external": False, "sev": ("medium", "high"), "text": "Outbound transfer above baseline from {src} to {dst}", "weight": 3},
    {"category": "Configuration", "type": "config.change", "source": "Cloud audit log", "external": False, "sev": ("info", "low"), "text": "Security group rule modified by {user}", "weight": 5},
]
_USERS = ["alice", "bob", "carol", "deploy", "svc_backup", "svc_ci", "root", "administrator", "dmitri.k", "priya.n"]
_PORTS = [22, 23, 80, 443, 445, 1433, 3306, 3389, 5432, 8080]
_SEVERITY_WEIGHT = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}


def _random_event(rng: random.Random, workspace_id: str, when: datetime) -> SecurityEvent:
    template = rng.choices(_TEMPLATES, weights=[t["weight"] for t in _TEMPLATES])[0]
    internal_ip = f"10.20.{rng.randint(1, 6)}.{rng.randint(5, 200)}"
    country = None
    if template["external"]:
        src, country = rng.choice(EXTERNAL_SOURCES)
        dst = rng.choice(ASSETS)[2]
    else:
        src, dst = internal_ip, rng.choice(ASSETS)[2]
        if template["type"] == "data.large_transfer":
            dst, country = rng.choice(EXTERNAL_SOURCES)
    user = rng.choice(_USERS)
    port = rng.choice(_PORTS)
    severity = rng.choice(template["sev"])
    age_days = (utcnow() - when).total_seconds() / 86400
    # Triage catches up with age, so recent weeks are comparable and the backlog looks like a real one.
    if age_days > 14:
        status = rng.choices(["resolved", "false_positive", "new"], weights=(75, 20, 5))[0]
    elif age_days > 1:
        status = rng.choices(["new", "investigating", "resolved", "false_positive"], weights=(12, 10, 60, 18))[0]
    else:
        status = rng.choices(["new", "investigating", "resolved"], weights=(70, 20, 10))[0]
    return SecurityEvent(
        workspace_id=workspace_id, occurred_at=when, source=template["source"], ingest_channel="demo", category=template["category"],
        event_type=template["type"], source_ip=src, destination_ip=dst, username=user if "{user}" in template["text"] else None,
        severity=severity, status=status, description=template["text"].format(user=user, src=src, dst=dst, port=port),
        evidence={"synthetic": True, "destination_port": port if template["category"] == "Network" else None, "sensor": template["source"]},
        country_code=country, is_demo=True,
    )


def _diurnal_times(rng: random.Random, now: datetime, count: int, days: int = 30) -> list[datetime]:
    """Business-hours activity, with more volume in recent days so the chart shows a real shape."""
    times = []
    while len(times) < count:
        age = rng.random() ** 1.3 * days * 86400
        when = now - timedelta(seconds=age)
        if rng.random() < (0.35 if when.hour < 7 or when.hour > 20 else 1.0) * (0.6 if when.weekday() >= 5 else 1.0):
            times.append(when)
    return sorted(times)


def _scenario_events(workspace_id: str, now: datetime) -> dict[str, list[SecurityEvent]]:
    def event(hours_ago: float, severity: str, category: str, event_type: str, source: str, description: str, src: str | None = None,
              dst: str | None = None, user: str | None = None, status: str = "investigating", country: str | None = None, **evidence) -> SecurityEvent:
        return SecurityEvent(workspace_id=workspace_id, occurred_at=now - timedelta(hours=hours_ago), source=source, ingest_channel="demo", category=category,
                             event_type=event_type, source_ip=src, destination_ip=dst, username=user, severity=severity, status=status, description=description,
                             evidence={"synthetic": True, **evidence}, country_code=country, is_demo=True)

    a = "203.0.113.45"
    return {
        "credential": [
            event(9.5, "high", "Authentication", "detection.repeated", "Linux auth logs", f"64 failed SSH logins for root from {a} within 8 minutes", a, "10.20.1.5", "root", country="RU", failed_attempts=64, window_minutes=8),
            event(9.3, "critical", "Authentication", "detection.success", "Linux auth logs", f"Successful login as svc_backup from {a} after repeated failures", a, "10.20.1.5", "svc_backup", country="RU", failures_before_success=64),
            event(9.2, "high", "Privilege Use", "privilege.use", "Linux auth logs", "svc_backup ran /usr/bin/cat /etc/shadow through sudo on bastion-01", "10.20.1.5", "10.20.1.5", "svc_backup", command="/usr/bin/cat /etc/shadow"),
            event(8.8, "high", "Authentication", "auth.success", "Linux auth logs", "svc_backup opened an SSH session from bastion-01 to erp-db-01", "10.20.1.5", "10.20.2.20", "svc_backup"),
            event(8.1, "high", "Data Movement", "data.large_transfer", "Network flow monitor", "2.4 GB outbound transfer from erp-db-01 to 203.0.113.45 over TCP/443", "10.20.2.20", a, "svc_backup", country="RU", bytes=2_400_000_000),
        ],
        "phishing": [
            event(30, "medium", "Email", "email.suspicious_link", "Mail gateway", "Email with a link to login-portal-update.example delivered to 14 mailboxes", "192.0.2.130", "10.20.2.40", status="resolved", country="ID", recipients=14),
            event(29.4, "high", "Web", "web.credential_form", "Secure web gateway", "wks-104 submitted a form to login-portal-update.example", "10.20.6.14", "192.0.2.130", "carol", status="resolved", country="ID"),
            event(28.9, "high", "Authentication", "auth.mfa_denied", "Identity provider", "MFA denied for carol from an unfamiliar address", "192.0.2.130", None, "carol", status="resolved", country="ID"),
        ],
        "web": [
            event(3.4, "high", "Web Application", "web.attack_pattern", "Web application firewall", "18 SQL injection pattern matches against /search on portal-web-01", "192.0.2.77", "10.20.2.9", status="new", country="RO", rule="942100", matches=18),
            event(3.1, "medium", "Web Application", "web.attack_pattern", "Web application firewall", "Path traversal pattern on /download blocked with HTTP 403", "192.0.2.77", "10.20.2.9", status="new", country="RO", rule="930110"),
            event(2.9, "high", "Web Application", "web.server_error", "portal-web-01", "HTTP 500 responses to requests carrying SQL syntax from 192.0.2.77", "192.0.2.77", "10.20.2.9", status="new", country="RO", http_500=6),
        ],
        "malware": [
            event(76, "high", "Malware", "malware.detected", "Endpoint protection", "Trojan-like file invoice_tool.exe quarantined on wks-104", None, "10.20.6.14", "carol", status="resolved", file="invoice_tool.exe"),
            event(75.5, "medium", "Network", "network.beacon", "Network IDS", "Periodic outbound connections from wks-104 to cdn-telemetry-sync.example", "10.20.6.14", "192.0.2.14", status="resolved", country="KR"),
        ],
        "scan": [
            event(140, "low", "Network", "network.port_scan", "Network IDS", "Port sweep from 198.51.100.88 matched the authorised vulnerability scanner schedule", "198.51.100.88", "10.20.1.5", status="false_positive", country="US"),
        ],
    }


def _seed_incidents(db: Session, workspace_id: str, users: list[User], groups: dict[str, list[SecurityEvent]], now: datetime) -> None:
    lead, second = users[0], users[min(1, len(users) - 1)]
    third = users[min(2, len(users) - 1)]
    specs = [
        ("credential", "Suspected credential compromise on bastion-01", "critical", "investigating", lead,
         "A login as svc_backup from an external address followed 64 failures, then privileged commands and a large outbound transfer from erp-db-01. Whether data left the network is not confirmed.",
         9.0, ["Disabled svc_backup and rotated its credentials. Awaiting flow captures from fw-edge-01 to confirm what was transferred.",
               "The account normally logs in only from backup-01, so this source address is unexpected."]),
        ("web", "SQL injection attempts against customer portal", "high", "new", second,
         "WAF matched repeated SQL injection patterns from one address. Six HTTP 500 responses need review to establish whether any query reached the database.",
         2.5, ["Pulled application logs for the 500 responses. No confirmation of data access so far."]),
        ("phishing", "Credential phishing campaign targeting finance", "high", "contained", third,
         "Fourteen mailboxes received a link to a fake sign-in page. One user submitted the form; MFA blocked the following login attempt.",
         26, ["Link blocked at the web gateway, messages purged, and carol's password reset."]),
        ("malware", "Malware quarantine on wks-104", "medium", "resolved", lead,
         "Endpoint protection quarantined a file on wks-104. Beacon-like traffic was observed before quarantine and stopped afterwards.",
         60, ["Host reimaged. No further beacon traffic seen in the following 48 hours."]),
        ("scan", "Scanner traffic flagged as port sweep", "low", "closed", second,
         "The sweep matched the authorised vulnerability scanner's address and schedule. Closed as a false positive.",
         130, ["Confirmed with the vulnerability management team and added a tuning note."]),
    ]
    for group, title, severity, status, assignee, description, updated_hours, notes in specs:
        created = groups[group][0].occurred_at + timedelta(minutes=20)
        updated = now - timedelta(hours=updated_hours)
        incident = Incident(workspace_id=workspace_id, title=title, description=description, severity=severity, status=status, assignee_id=assignee.id,
                            created_by_id=lead.id, is_demo=True, created_at=created, updated_at=updated)
        db.add(incident)
        db.flush()
        for event in groups[group]:
            db.add(IncidentEvent(incident_id=incident.id, event_id=event.id, linked_at=created))
        db.add(IncidentActivity(incident_id=incident.id, actor_id=lead.id, action="created", detail=f"Incident created with severity {severity}", created_at=created))
        db.add(IncidentActivity(incident_id=incident.id, actor_id=lead.id, action="events_linked", detail=f"Linked {len(groups[group])} related events", created_at=created + timedelta(minutes=1)))
        db.add(IncidentActivity(incident_id=incident.id, actor_id=lead.id, action="assigned", detail=f"Assigned to {assignee.full_name}", created_at=created + timedelta(minutes=3)))
        if status != "new":
            db.add(IncidentActivity(incident_id=incident.id, actor_id=assignee.id, action="status_changed", detail=f"Status changed from new to {status}", created_at=updated))
        for offset, body in enumerate(notes):
            db.add(IncidentNote(incident_id=incident.id, author_id=assignee.id, body=body, created_at=updated - timedelta(minutes=10 * (len(notes) - offset))))


def _seed_indicators(db: Session, workspace_id: str) -> None:
    for (kind, value), sample in SAMPLE_INTEL.items():
        db.add(ThreatIndicator(workspace_id=workspace_id, indicator_type=kind, value=value, risk_level=sample["risk"], source="Sample dataset",
                               description=sample["summary"], tags=sample["categories"], is_demo=True))
    extras = [
        ("ip", "203.0.113.12", "medium", "SSH scanning"), ("ip", "203.0.113.87", "high", "Credential abuse"),
        ("ip", "198.51.100.140", "medium", "Web probe"), ("ip", "192.0.2.14", "high", "Suspected C2"),
        ("domain", "invoice-portal-secure.example", "high", "Phishing"), ("domain", "update-agent-cdn.example", "medium", "Suspected C2"),
        ("url", "https://cdn-telemetry-sync.example/beacon", "medium", "Suspected C2"),
        ("hash", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "low", "Test data"),
    ]
    for kind, value, risk, tag in extras:
        db.add(ThreatIndicator(workspace_id=workspace_id, indicator_type=kind, value=value, risk_level=risk, source="Sample dataset",
                               description=f"Fictional sample indicator: {tag.lower()}.", tags=[tag], is_demo=True))


def _seed_upload(db: Session, workspace: Workspace, user: User, now: datetime) -> None:
    text = sample_logs.ssh_auth_log(now - timedelta(hours=14))
    outcome = parse_log(text, ".log")
    summary = analyse(outcome.records)
    upload = LogUpload(workspace_id=workspace.id, uploaded_by_id=user.id, filename="demo_ssh_auth.log", size_bytes=len(text.encode()),
                       sha256=hashlib.sha256(text.encode()).hexdigest(), detected_format=outcome.detected_format, status="completed", progress=100, is_demo=True,
                       completed_at=now - timedelta(hours=13), created_at=now - timedelta(hours=13))
    db.add(upload)
    db.flush()
    upload.result = LogAnalysisResult(
        upload_id=upload.id, total_records=outcome.total_lines, parsed_records=len(outcome.records), unparsed_records=outcome.unparsed,
        suspicious_records=summary.suspicious, auth_failures=summary.auth_failures, fields_detected=outcome.fields_detected,
        severity_distribution=summary.severity_distribution, top_ips=summary.top_ips, timeline=summary.timeline, findings=summary.findings,
        repeated_events=summary.repeated, first_event_at=summary.first_event, last_event_at=summary.last_event,
    )
    db.flush()
    db.add(AIAnalysisResult(workspace_id=workspace.id, subject_type="upload", subject_id=upload.id, mode="demo", provider="none", model="rule-template",
                            content=ai_demo.log_analysis(upload_dict(upload)), created_by_id=user.id))


def _seed_conversation(db: Session, workspace: Workspace, user: User) -> None:
    conversation = AIConversation(workspace_id=workspace.id, user_id=user.id, title="Which open events need attention first?")
    db.add(conversation)
    db.flush()
    question = "Which open high-severity events should I investigate first?"
    db.add(AIMessage(conversation_id=conversation.id, role="user", content=question))
    answer = ai_demo.analyst_answer(question, build_context(db, workspace.id, question))
    db.add(AIMessage(conversation_id=conversation.id, role="assistant", content=answer["summary"], structured=answer, mode="demo", provider="none",
                     model="rule-template", created_at=utcnow() + timedelta(seconds=1)))


def load_demo_data(db: Session, workspace: Workspace, users: list[User], seed: int = 20261104, volume: int = 2200) -> None:
    rng = random.Random(seed)  # nosec B311 - reproducible synthetic data
    now = utcnow()
    db.add_all(_random_event(rng, workspace.id, when) for when in _diurnal_times(rng, now, volume))
    groups = _scenario_events(workspace.id, now)
    for group in groups.values():
        db.add_all(group)
    db.add_all(Asset(workspace_id=workspace.id, name=name, asset_type=kind, ip_address=ip, criticality=crit, owner=owner, is_demo=True)
               for name, kind, ip, crit, owner in ASSETS)
    db.flush()
    _seed_incidents(db, workspace.id, users, groups, now)
    _seed_indicators(db, workspace.id)
    _seed_upload(db, workspace, users[0], now)
    db.flush()
    _seed_conversation(db, workspace, users[0])
    workspace.demo_loaded = True
    workspace.demo_anchor_at = now


def clear_demo_data(db: Session, workspace: Workspace) -> None:
    """Remove only synthetic rows. Anything real in the workspace is left alone."""
    ws = workspace.id
    db.execute(delete(Incident).where(Incident.workspace_id == ws, Incident.is_demo.is_(True)))
    upload_ids = list(db.scalars(select(LogUpload.id).where(LogUpload.workspace_id == ws, LogUpload.is_demo.is_(True))))
    if upload_ids:
        db.execute(delete(AIAnalysisResult).where(AIAnalysisResult.workspace_id == ws, AIAnalysisResult.subject_id.in_(upload_ids)))
    db.execute(delete(LogUpload).where(LogUpload.workspace_id == ws, LogUpload.is_demo.is_(True)))
    event_ids = select(SecurityEvent.id).where(SecurityEvent.workspace_id == ws, SecurityEvent.is_demo.is_(True))
    db.execute(delete(AIAnalysisResult).where(AIAnalysisResult.workspace_id == ws, AIAnalysisResult.subject_id.in_(event_ids)))
    db.execute(delete(SecurityEvent).where(SecurityEvent.workspace_id == ws, SecurityEvent.is_demo.is_(True)))
    db.execute(delete(Asset).where(Asset.workspace_id == ws, Asset.is_demo.is_(True)))
    db.execute(delete(ThreatIndicator).where(ThreatIndicator.workspace_id == ws, ThreatIndicator.is_demo.is_(True)))
    db.execute(delete(IndicatorLookup).where(IndicatorLookup.workspace_id == ws, IndicatorLookup.mode == "demo"))
    db.execute(delete(AIConversation).where(AIConversation.workspace_id == ws, AIConversation.id.in_(
        select(AIMessage.conversation_id).where(AIMessage.mode == "demo"))))
    workspace.demo_loaded = False
    workspace.demo_anchor_at = None


def refresh_demo_timelines() -> int:
    """Move synthetic records forward so a demo opened days later still shows recent activity."""
    shifted = 0
    with session_scope() as db:
        now = utcnow()
        for workspace in db.scalars(select(Workspace).where(Workspace.demo_loaded.is_(True))).all():
            anchor = workspace.demo_anchor_at
            if anchor is None or now - anchor < timedelta(hours=6):
                continue
            delta = now - anchor
            ws = workspace.id
            # Row by row: datetime arithmetic in SQL is not portable between SQLite and PostgreSQL.
            for event_id, occurred_at in db.execute(select(SecurityEvent.id, SecurityEvent.occurred_at).where(
                    SecurityEvent.workspace_id == ws, SecurityEvent.is_demo.is_(True))).all():
                db.execute(update(SecurityEvent).where(SecurityEvent.id == event_id).values(occurred_at=occurred_at + delta))
            incident_ids = select(Incident.id).where(Incident.workspace_id == ws, Incident.is_demo.is_(True))
            for note in db.scalars(select(IncidentNote).where(IncidentNote.incident_id.in_(incident_ids))).all():
                note.created_at += delta
            for item in db.scalars(select(IncidentActivity).where(IncidentActivity.incident_id.in_(incident_ids))).all():
                item.created_at += delta
            for incident_id, created_at, updated_at in db.execute(select(Incident.id, Incident.created_at, Incident.updated_at).where(
                    Incident.workspace_id == ws, Incident.is_demo.is_(True))).all():
                db.execute(update(Incident).where(Incident.id == incident_id).values(created_at=created_at + delta, updated_at=updated_at + delta))
            workspace.demo_anchor_at = now
            shifted += 1
    return shifted


def ensure_demo_account() -> None:
    """Create the shared demo workspace and analysts on first start. Passwords are random unless configured."""
    settings = get_settings()
    if not settings.seed_demo_account:
        return
    with session_scope() as db:
        if db.scalar(select(User).where(User.email == settings.demo_user_email)):
            return
        workspace = Workspace(name="Meridian Labs (Demo)")
        db.add(workspace)
        db.flush()
        people = [(settings.demo_user_email, "Jordan Reyes", "SOC Lead", "owner"),
                  ("sam.okafor@sentinelcore.example", "Sam Okafor", "Security Analyst", "analyst"),
                  ("mei.tanaka@sentinelcore.example", "Mei Tanaka", "Threat Hunter", "analyst")]
        users = []
        for index, (email, name, title, role) in enumerate(people):
            password = settings.demo_user_password if index == 0 and settings.demo_user_password else new_token()
            users.append(User(workspace_id=workspace.id, email=email, full_name=name, job_title=title, role=role, password_hash=hash_password(password)))
        db.add_all(users)
        db.flush()
        load_demo_data(db, workspace, users)
    logger.info("Demo workspace created.")
