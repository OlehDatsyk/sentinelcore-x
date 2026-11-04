"""Request and response models. Responses are explicit, so sensitive columns cannot leak."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

T = TypeVar("T")
Severity = Literal["critical", "high", "medium", "low", "info"]
EventStatus = Literal["new", "investigating", "resolved", "false_positive"]
IncidentStatus = Literal["new", "investigating", "contained", "resolved", "closed"]
Role = Literal["owner", "admin", "analyst", "viewer"]
IndicatorType = Literal["ip", "domain", "url", "hash"]
ReportType = Literal["security_overview", "threat_analysis", "log_analysis", "incident_investigation", "activity_summary"]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


def _validate_password(value: str) -> str:
    if len(value) < 12:
        raise ValueError("Password must be at least 12 characters.")
    if len(value) > 128:
        raise ValueError("Password must be at most 128 characters.")
    if not (re.search(r"[A-Za-z]", value) and re.search(r"[^A-Za-z]", value)):
        raise ValueError("Password must contain letters and at least one number or symbol.")
    return value


def _validate_ip(value: str | None) -> str | None:
    if value in (None, ""):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("Must be a valid IPv4 or IPv6 address.") from exc


class RegisterIn(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=120)
    workspace_name: str = Field(min_length=2, max_length=120)
    password: str
    load_demo_data: bool = True

    _pw = field_validator("password")(_validate_password)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ForgotPasswordIn(BaseModel):
    email: EmailStr


class ResetPasswordIn(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    password: str

    _pw = field_validator("password")(_validate_password)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str

    _pw = field_validator("new_password")(_validate_password)


class WorkspaceOut(ORMModel):
    id: str
    name: str
    timezone: str
    retention_days: int
    ai_provider: str
    demo_loaded: bool


class UserOut(ORMModel):
    id: str
    email: str
    full_name: str
    job_title: str | None
    role: str
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class MeOut(BaseModel):
    user: UserOut
    workspace: WorkspaceOut


class ProfileUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=120)
    job_title: str | None = Field(default=None, max_length=120)


class WorkspaceUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    timezone: str | None = Field(default=None, min_length=1, max_length=64)
    retention_days: int | None = Field(default=None, ge=7, le=3650)
    ai_provider: Literal["auto", "anthropic", "openai", "gemini", "none"] | None = None


class MemberCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=120)
    job_title: str | None = Field(default=None, max_length=120)
    role: Literal["admin", "analyst", "viewer"] = "analyst"


class MemberCreated(BaseModel):
    user: UserOut
    temporary_password: str


class MemberUpdate(BaseModel):
    role: Literal["admin", "analyst", "viewer"] | None = None
    is_active: bool | None = None


class SessionOut(ORMModel):
    id: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    current: bool = False


class AssetIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    asset_type: Literal["server", "workstation", "network", "cloud", "application", "database"] = "server"
    ip_address: str | None = None
    criticality: Literal["critical", "high", "medium", "low"] = "medium"
    owner: str | None = Field(default=None, max_length=120)

    _ip = field_validator("ip_address")(_validate_ip)


class AssetOut(ORMModel):
    id: str
    name: str
    asset_type: str
    ip_address: str | None
    criticality: str
    owner: str | None
    is_demo: bool
    created_at: datetime


class EventOut(ORMModel):
    id: str
    ref: str
    occurred_at: datetime
    source: str
    ingest_channel: str
    category: str
    event_type: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    severity: str
    status: str
    analysis_status: str
    description: str
    country_code: str | None
    is_demo: bool
    upload_id: str | None


class RiskFactor(BaseModel):
    label: str
    points: int


class RiskAssessment(BaseModel):
    score: int
    level: str
    factors: list[RiskFactor]
    method: str


class AIAnalysisOut(ORMModel):
    id: str
    subject_type: str
    subject_id: str
    mode: str
    provider: str
    model: str
    content: dict[str, Any]
    input_tokens: int | None
    output_tokens: int | None
    created_at: datetime


class EventDetail(EventOut):
    evidence: dict[str, Any]
    risk: RiskAssessment
    related: list[EventOut]
    next_steps: list[str]
    ai_analysis: AIAnalysisOut | None
    incidents: list[dict[str, str]]


class EventUpdate(BaseModel):
    status: EventStatus


class EventIngest(BaseModel):
    occurred_at: datetime | None = None
    source: str = Field(min_length=1, max_length=120)
    category: str = Field(min_length=1, max_length=60)
    event_type: str = Field(min_length=1, max_length=80)
    severity: Severity
    description: str = Field(min_length=1, max_length=5000)
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = Field(default=None, max_length=120)
    country_code: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")
    evidence: dict[str, Any] = Field(default_factory=dict)

    _src = field_validator("source_ip")(_validate_ip)
    _dst = field_validator("destination_ip")(_validate_ip)


class IngestBatch(BaseModel):
    events: list[EventIngest] = Field(min_length=1, max_length=500)


class UploadOut(ORMModel):
    id: str
    filename: str
    size_bytes: int
    sha256: str
    detected_format: str | None
    status: str
    progress: int
    error_message: str | None
    is_demo: bool
    created_at: datetime
    completed_at: datetime | None


class AnalysisOut(ORMModel):
    total_records: int
    parsed_records: int
    unparsed_records: int
    suspicious_records: int
    auth_failures: int
    fields_detected: list[Any]
    severity_distribution: dict[str, int]
    top_ips: list[Any]
    timeline: list[Any]
    findings: list[Any]
    repeated_events: list[Any]
    first_event_at: datetime | None
    last_event_at: datetime | None


class UploadDetail(UploadOut):
    result: AnalysisOut | None
    ai_analysis: AIAnalysisOut | None


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=10000)
    severity: Severity = "medium"
    status: IncidentStatus = "new"
    assignee_id: str | None = Field(default=None, max_length=36)
    event_ids: list[str] = Field(default_factory=list, max_length=200)


class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    severity: Severity | None = None
    status: IncidentStatus | None = None
    assignee_id: str | None = Field(default=None, max_length=36)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=10000)


class LinkEventsIn(BaseModel):
    event_ids: list[str] = Field(min_length=1, max_length=200)


class UserBrief(ORMModel):
    id: str
    full_name: str
    email: str


class IncidentOut(ORMModel):
    id: str
    ref: str
    title: str
    description: str
    severity: str
    status: str
    assignee: UserBrief | None
    is_demo: bool
    created_at: datetime
    updated_at: datetime
    event_count: int = 0


class NoteOut(ORMModel):
    id: str
    body: str
    author: UserBrief | None
    created_at: datetime


class ActivityOut(ORMModel):
    id: str
    action: str
    detail: str
    actor: UserBrief | None
    created_at: datetime


class IncidentDetail(IncidentOut):
    notes: list[NoteOut]
    activity: list[ActivityOut]
    events: list[EventOut]


class IndicatorIn(BaseModel):
    indicator_type: IndicatorType
    value: str = Field(min_length=1, max_length=2048)
    risk_level: Literal["critical", "high", "medium", "low", "info"] = "medium"
    source: str = Field(default="Analyst", min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=20)


class IndicatorOut(ORMModel):
    id: str
    indicator_type: str
    value: str
    risk_level: str
    source: str
    description: str | None
    tags: list[str]
    is_demo: bool
    created_at: datetime


class LookupIn(BaseModel):
    indicator_type: IndicatorType | None = None
    value: str = Field(min_length=1, max_length=2048)


class LookupOut(ORMModel):
    id: str
    indicator_type: str
    value: str
    risk_level: str
    mode: str
    results: dict[str, Any]
    created_at: datetime


class ConversationIn(BaseModel):
    title: str | None = Field(default=None, max_length=160)
    context_type: Literal["event", "incident", "upload"] | None = None
    context_id: str | None = Field(default=None, max_length=36)


class ConversationOut(ORMModel):
    id: str
    title: str
    context_type: str | None
    context_id: str | None
    context_label: str | None = None
    created_at: datetime
    updated_at: datetime


class MessageIn(BaseModel):
    content: str = Field(min_length=1, max_length=8000)


class MessageOut(ORMModel):
    id: str
    role: str
    content: str
    structured: dict[str, Any] | None
    mode: str | None
    provider: str | None
    model: str | None
    input_tokens: int | None
    output_tokens: int | None
    created_at: datetime


class ConversationDetail(ConversationOut):
    messages: list[MessageOut]


class ReportIn(BaseModel):
    report_type: ReportType
    title: str | None = Field(default=None, max_length=200)
    days: int = Field(default=30, ge=1, le=365)
    incident_id: str | None = Field(default=None, max_length=36)
    upload_id: str | None = Field(default=None, max_length=36)


class ReportSummary(ORMModel):
    id: str
    report_type: str
    title: str
    parameters: dict[str, Any]
    contains_demo: bool
    created_at: datetime
    created_by: UserBrief | None


class ReportDetail(ReportSummary):
    content: dict[str, Any]


class IntegrationUpdate(BaseModel):
    api_key: str | None = Field(default=None, min_length=8, max_length=512)
    enabled: bool | None = None
    model: str | None = Field(default=None, max_length=80)
    clear_key: bool = False


class AuditOut(ORMModel):
    id: str
    actor_email: str | None
    action: str
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: dict[str, Any]
    created_at: datetime
