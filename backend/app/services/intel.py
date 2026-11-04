"""Threat intelligence lookups: local checks, VirusTotal, AbuseIPDB and labelled sample data.

Every result names its source and is flagged `verified` only when it came from a real provider
response. An indicator with no provider result stays "unknown": no verdict is ever inferred.
Indicators are only sent to the fixed provider endpoints below and are never fetched directly.
"""
from __future__ import annotations

import base64
import ipaddress
import logging
import re
from datetime import timedelta
from urllib.parse import quote, urlparse

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import IndicatorLookup, Integration, SecurityEvent, ThreatIndicator, Workspace, utcnow
from ..security import decrypt_secret
from .logparser import is_internal_ip

logger = logging.getLogger("sentinelcore.intel")
VT_BASE = "https://www.virustotal.com/api/v3"
ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"
_RISK_RANK = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")

# Fictional values on reserved documentation ranges (RFC 5737, RFC 2606), so they cannot name anyone real.
SAMPLE_INTEL: dict[tuple[str, str], dict] = {
    ("ip", "203.0.113.45"): {"risk": "high", "summary": "Sample record: repeated SSH authentication abuse reports.", "categories": ["SSH brute force", "Credential abuse"], "reports": 148, "confidence": 92},
    ("ip", "198.51.100.23"): {"risk": "medium", "summary": "Sample record: internet-wide scanning behaviour.", "categories": ["Port scan"], "reports": 37, "confidence": 61},
    ("ip", "192.0.2.77"): {"risk": "low", "summary": "Sample record: a single old report, no recent activity.", "categories": ["Web probe"], "reports": 1, "confidence": 8},
    ("domain", "login-portal-update.example"): {"risk": "high", "summary": "Sample record: credential phishing landing page.", "categories": ["Phishing"], "reports": 22, "confidence": 88},
    ("domain", "cdn-telemetry-sync.example"): {"risk": "medium", "summary": "Sample record: suspected beaconing destination.", "categories": ["Suspected C2"], "reports": 6, "confidence": 55},
    ("url", "https://login-portal-update.example/verify"): {"risk": "high", "summary": "Sample record: phishing form imitating a sign-in page.", "categories": ["Phishing"], "reports": 14, "confidence": 85},
    ("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"): {"risk": "info", "summary": "Sample record: this is the SHA-256 of an empty file, so it says nothing about malice.", "categories": ["Empty file"], "reports": 0, "confidence": 100},
    ("hash", "5d41402abc4b2a76b9719d911017c592"): {"risk": "low", "summary": "Sample record: MD5 of a harmless test string.", "categories": ["Test data"], "reports": 0, "confidence": 40},
}


class IndicatorError(ValueError):
    """The value is not a valid indicator. The message is safe to show to the user."""


def detect_type(value: str) -> str:
    text = value.strip()
    try:
        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        pass
    lowered = text.lower()
    if _HASH.fullmatch(lowered):
        return "hash"
    if lowered.startswith(("http://", "https://")):
        return "url"
    if _DOMAIN.fullmatch(lowered):
        return "domain"
    raise IndicatorError("Enter a valid IP address, domain, http(s) URL, or MD5/SHA-1/SHA-256 hash.")


def normalise(indicator_type: str | None, value: str) -> tuple[str, str]:
    text = value.strip()
    detected = detect_type(text)
    if indicator_type and indicator_type != detected:
        raise IndicatorError(f"That value looks like a {detected} indicator, not a {indicator_type} indicator.")
    if detected == "ip":
        return detected, str(ipaddress.ip_address(text))
    if detected == "url":
        parsed = urlparse(text)
        if not parsed.hostname:
            raise IndicatorError("The URL has no host name.")
        return detected, text
    return detected, text.lower()


def resolve_key(db: Session, workspace_id: str, provider: str, env_value: str) -> tuple[str | None, str | None]:
    """A workspace key takes precedence over the environment. Returns (key, origin)."""
    row = db.scalar(select(Integration).where(Integration.workspace_id == workspace_id, Integration.provider == provider))
    if row is not None:
        if not row.enabled:
            return None, None
        if row.encrypted_key:
            key = decrypt_secret(row.encrypted_key)
            if key:
                return key, "workspace"
    return (env_value, "environment") if env_value else (None, None)


def _error_result(provider: str, response: httpx.Response) -> dict:
    code = response.status_code
    if code == 429:
        retry = response.headers.get("retry-after")
        return {"provider": provider, "status": "rate_limited", "verified": False,
                "summary": f"{provider} rate limit reached." + (f" Retry after {retry} seconds." if retry else " Try again later.")}
    if code in {401, 403}:
        return {"provider": provider, "status": "error", "verified": False, "summary": f"{provider} rejected the configured API key."}
    return {"provider": provider, "status": "unavailable", "verified": False, "summary": f"{provider} returned HTTP {code}."}


def _vt_path(indicator_type: str, value: str) -> str:
    if indicator_type == "ip":
        return f"/ip_addresses/{quote(value, safe='')}"
    if indicator_type == "domain":
        return f"/domains/{quote(value, safe='')}"
    if indicator_type == "hash":
        return f"/files/{value}"
    return "/urls/" + base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def query_virustotal(client: httpx.Client, key: str, indicator_type: str, value: str) -> dict:
    provider = "VirusTotal"
    try:
        response = client.get(VT_BASE + _vt_path(indicator_type, value), headers={"x-apikey": key})
    except httpx.TimeoutException:
        return {"provider": provider, "status": "unavailable", "verified": False, "summary": "VirusTotal did not respond in time."}
    except httpx.HTTPError:
        return {"provider": provider, "status": "unavailable", "verified": False, "summary": "VirusTotal could not be reached."}
    if response.status_code == 404:
        return {"provider": provider, "status": "not_found", "verified": True, "risk": "unknown", "summary": "VirusTotal has no record of this indicator."}
    if response.status_code != 200:
        return _error_result(provider, response)
    try:
        attributes = response.json()["data"]["attributes"]
        stats = attributes["last_analysis_stats"]
    except (KeyError, TypeError, ValueError):
        return {"provider": provider, "status": "unavailable", "verified": False, "summary": "VirusTotal returned an unexpected response."}
    malicious, suspicious = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    total = sum(int(count) for count in stats.values() if isinstance(count, int))
    risk = "critical" if malicious >= 10 else "high" if malicious >= 5 else "medium" if malicious >= 1 else "low" if suspicious else "info"
    return {
        "provider": provider, "status": "ok", "verified": True, "risk": risk,
        "summary": f"{malicious} of {total} engines flagged this as malicious and {suspicious} as suspicious.",
        "data": {"malicious": malicious, "suspicious": suspicious, "engines": total, "reputation": attributes.get("reputation"),
                 "country": attributes.get("country"), "as_owner": attributes.get("as_owner"),
                 "last_analysis_date": attributes.get("last_analysis_date"), "type_description": attributes.get("type_description")},
    }


def query_abuseipdb(client: httpx.Client, key: str, value: str) -> dict:
    provider = "AbuseIPDB"
    try:
        response = client.get(f"{ABUSEIPDB_BASE}/check", params={"ipAddress": value, "maxAgeInDays": 90},
                              headers={"Key": key, "Accept": "application/json"})
    except httpx.TimeoutException:
        return {"provider": provider, "status": "unavailable", "verified": False, "summary": "AbuseIPDB did not respond in time."}
    except httpx.HTTPError:
        return {"provider": provider, "status": "unavailable", "verified": False, "summary": "AbuseIPDB could not be reached."}
    if response.status_code != 200:
        return _error_result(provider, response)
    try:
        data = response.json()["data"]
        score = int(data["abuseConfidenceScore"])
    except (KeyError, TypeError, ValueError):
        return {"provider": provider, "status": "unavailable", "verified": False, "summary": "AbuseIPDB returned an unexpected response."}
    risk = "critical" if score >= 90 else "high" if score >= 75 else "medium" if score >= 25 else "low" if score > 0 else "info"
    return {
        "provider": provider, "status": "ok", "verified": True, "risk": risk,
        "summary": f"Abuse confidence score {score}/100 from {data.get('totalReports', 0)} reports in the last 90 days.",
        "data": {"abuse_confidence": score, "total_reports": data.get("totalReports"), "country": data.get("countryCode"), "isp": data.get("isp"),
                 "usage_type": data.get("usageType"), "last_reported_at": data.get("lastReportedAt"), "is_whitelisted": data.get("isWhitelisted")},
    }


def _local_context(db: Session, workspace_id: str, indicator_type: str, value: str) -> dict:
    context: dict = {"provider": "Local analysis", "status": "ok", "verified": True, "data": {}}
    details = context["data"]
    if indicator_type == "ip":
        ip = ipaddress.ip_address(value)
        documentation = ip.version == 4 and any(ip in ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
        scope = "documentation" if documentation else "internal" if is_internal_ip(value) else "public" if ip.is_global else "reserved"
        details.update(version=ip.version, address_space=scope)
        if documentation:
            details["note"] = "Reserved for documentation (RFC 5737). It should never appear in real traffic."
        context["summary"] = f"IPv{ip.version} address in {scope} space."
    elif indicator_type == "domain":
        details.update(labels=value.count(".") + 1, tld=value.rsplit(".", 1)[-1], length=len(value))
        context["summary"] = f"Domain with {details['labels']} labels under .{details['tld']}. Only its syntax was checked; it was not resolved."
    elif indicator_type == "url":
        parsed = urlparse(value)
        details.update(scheme=parsed.scheme, host=parsed.hostname, path=parsed.path, uses_tls=parsed.scheme == "https")
        context["summary"] = f"URL on host {parsed.hostname}. The URL was not fetched or opened."
    else:
        details["algorithm"] = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}[len(value)]
        context["summary"] = f"{details['algorithm']} hash format."

    if indicator_type == "ip":
        matches = db.scalars(
            select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id, or_(SecurityEvent.source_ip == value, SecurityEvent.destination_ip == value))
            .order_by(SecurityEvent.occurred_at.desc()).limit(10)
        ).all()
    else:
        pattern = "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        matches = db.scalars(
            select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id, SecurityEvent.description.ilike(pattern, escape="\\"))
            .order_by(SecurityEvent.occurred_at.desc()).limit(10)
        ).all()
    details["workspace_events"] = [
        {"id": e.id, "ref": e.ref, "severity": e.severity, "event_type": e.event_type, "occurred_at": e.occurred_at.isoformat(), "is_demo": e.is_demo}
        for e in matches
    ]
    return context


def analyse_indicator(db: Session, workspace: Workspace, user_id: str | None, indicator_type: str | None, value: str,
                      transport: httpx.BaseTransport | None = None) -> IndicatorLookup:
    settings = get_settings()
    kind, normalised = normalise(indicator_type, value)

    vt_key, _ = resolve_key(db, workspace.id, "virustotal", settings.virustotal_api_key)
    abuse_key, _ = resolve_key(db, workspace.id, "abuseipdb", settings.abuseipdb_api_key)
    if vt_key or (abuse_key and kind == "ip"):
        cutoff = utcnow() - timedelta(minutes=settings.intel_cache_minutes)
        cached = db.scalar(
            select(IndicatorLookup).where(
                IndicatorLookup.workspace_id == workspace.id, IndicatorLookup.indicator_type == kind, IndicatorLookup.value == normalised,
                IndicatorLookup.mode == "live", IndicatorLookup.created_at >= cutoff,
            ).order_by(IndicatorLookup.created_at.desc())
        )
        if cached is not None:
            return cached

    sources: list[dict] = [_local_context(db, workspace.id, kind, normalised)]
    known = db.scalar(select(ThreatIndicator).where(
        ThreatIndicator.workspace_id == workspace.id, ThreatIndicator.indicator_type == kind, ThreatIndicator.value == normalised))
    if known is not None:
        origin = "sample record" if known.is_demo else "analyst-recorded indicator"
        sources.append({"provider": "Workspace indicator database", "status": "ok", "verified": not known.is_demo, "sample": known.is_demo, "risk": known.risk_level,
                        "summary": f"Listed as {known.risk_level} risk by {known.source} ({origin})." + (f" {known.description}" if known.description else ""),
                        "data": {"indicator_id": known.id, "tags": known.tags}})

    external: list[dict] = []
    if vt_key or (abuse_key and kind == "ip"):
        with httpx.Client(timeout=settings.intel_timeout_seconds, transport=transport, follow_redirects=False) as client:
            if vt_key:
                external.append(query_virustotal(client, vt_key, kind, normalised))
            if abuse_key and kind == "ip":
                external.append(query_abuseipdb(client, abuse_key, normalised))
    sources.extend(external)
    has_live = any(item["status"] in {"ok", "not_found"} for item in external)

    sample = SAMPLE_INTEL.get((kind, normalised))
    mode = "live" if has_live else "local"
    if sample and not has_live:
        mode = "demo"
        sources.append({"provider": "Sample dataset", "status": "ok", "verified": False, "sample": True, "risk": sample["risk"],
                        "summary": sample["summary"], "data": {k: sample[k] for k in ("categories", "reports", "confidence")}})

    configured = [name for name, key in (("VirusTotal", vt_key), ("AbuseIPDB", abuse_key if kind == "ip" else None)) if key]
    risks = [item["risk"] for item in sources if item.get("risk")]
    risk = max(risks, key=lambda level: _RISK_RANK.get(level, 0), default="unknown")
    if not configured:
        note = "No threat intelligence provider is configured, so no external reputation data was retrieved."
    elif not has_live:
        note = "External providers were configured but returned no usable result for this lookup."
    else:
        note = "A verdict reflects provider data at lookup time. It is evidence to weigh, not proof of malicious activity."
    if sample and not has_live:
        note = "SAMPLE DATA: this demonstration result is not verified threat intelligence. " + note

    lookup = IndicatorLookup(workspace_id=workspace.id, user_id=user_id, indicator_type=kind, value=normalised, risk_level=risk, mode=mode,
                             results={"sources": sources, "note": note, "providers_configured": configured})
    db.add(lookup)
    return lookup
