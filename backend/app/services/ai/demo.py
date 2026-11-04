"""Demonstration mode: a rule-based template, used when no AI provider is configured.

No model runs here. The output restates real workspace records using fixed rules, and always says
so. It lets the product be explored without an API key without pretending to be AI analysis.
"""
from __future__ import annotations

DEMO_NOTICE = "Demonstration mode: no AI model was used. This response comes from fixed rules applied to your workspace records."
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _events_from(context: dict) -> list[dict]:
    events: list[dict] = []
    if context.get("focus_event"):
        events.append(context["focus_event"])
    if context.get("focus_incident"):
        events.extend(context["focus_incident"]["linked_events"])
    for key in ("mentioned_events", "events_for_mentioned_ips", "related_events", "recent_open_high_severity_events"):
        events.extend(context.get(key, []))
    for incident in context.get("mentioned_incidents", []):
        events.extend(incident["linked_events"])
    seen: set[str] = set()
    unique = [e for e in events if not (e["ref"] in seen or seen.add(e["ref"]))]
    return sorted(unique, key=lambda e: _ORDER.get(e["severity"], 9))


def _line(event: dict) -> str:
    who = f" from {event['source_ip']}" if event.get("source_ip") else ""
    tag = " [synthetic demo record]" if event.get("is_demo") else ""
    return f"{event['ref']} ({event['severity']}, {event['event_type']}){who}: {event['description'][:160]}{tag}"


_PLAYBOOK = {
    "Authentication": ["Confirm with the account owner whether the activity was theirs.", "Review logins for the affected accounts around these timestamps.", "Require MFA and rate limit the affected service if it is not already protected."],
    "Network": ["Check whether the source is an authorised scanner or a known system.", "Review any allowed connections from the source.", "Restrict unnecessary exposure at the perimeter."],
    "Web Application": ["Review application logs and response codes for the flagged requests.", "Confirm input validation or WAF coverage for the targeted paths."],
    "Malware": ["Check the disposition in the originating security tool.", "Isolate the host if the detection was not remediated.", "Search for the same indicators on other hosts."],
}
_DEFAULT_ACTIONS = ["Review the listed records in Security Monitoring.", "Link related records to an incident so the investigation is tracked.", "Add the missing log sources listed below."]


def analyst_answer(question: str, context: dict) -> dict:
    events = _events_from(context)
    upload = context.get("focus_upload")
    incident = context.get("focus_incident")
    if upload and upload.get("findings") is not None:
        findings = upload["findings"]
        evidence = [f"{f['title']}: {f['description']}" for f in findings[:6]]
        worst = findings[0]["severity"] if findings else "informational"
        summary = (f"{upload['filename']} contains {upload.get('total_records', 0)} records; the detection rules flagged "
                   f"{upload.get('suspicious_records', 0)} and produced {len(findings)} findings.")
        actions = [f["recommendation"] for f in findings[:5]] or _DEFAULT_ACTIONS
        explanation = findings[0]["possible_explanation"] if findings else "No detection rule matched this file."
    elif events:
        worst = events[0]["severity"]
        evidence = [_line(e) for e in events[:8]]
        subject = f"Incident {incident['ref']} ({incident['title']})" if incident else "The retrieved records"
        summary = f"{subject}: {len(events)} related record(s) were retrieved, the most severe rated {worst}."
        actions = _PLAYBOOK.get(events[0].get("category"), _DEFAULT_ACTIONS)
        explanation = "Fixed rules cannot weigh competing explanations. A configured AI provider, or an analyst, would need to assess intent from these records."
    else:
        worst = "undetermined"
        evidence = []
        summary = "No matching records were found in this workspace for that question."
        actions = ["Upload relevant logs in Log Analysis, or attach an event or incident to this conversation."]
        explanation = "There is not enough data to offer an explanation."
    risk_level = {"info": "informational"}.get(worst, worst)
    has_demo = any(e.get("is_demo") for e in events) or bool(upload and upload.get("is_demo"))
    limitations = DEMO_NOTICE + " It did not interpret your question beyond finding matching records."
    if has_demo:
        limitations += " The records cited include synthetic demonstration data, not real activity."
    return {
        "summary": summary,
        "evidence": evidence,
        "risk_level": risk_level,
        "risk_assessment": f"Based only on the severity stored on the records: {risk_level}. This is not an independent assessment.",
        "possible_explanation": explanation,
        "recommended_actions": actions,
        "missing_information": ["Asset ownership and expected-behaviour context", "Logs from adjacent systems for the same time window"],
        "confidence": "low",
        "confidence_and_limitations": limitations,
    }


def log_analysis(upload: dict) -> dict:
    findings = upload.get("findings", [])
    confirmed = [
        f"{upload.get('total_records', 0)} records were read and {upload.get('parsed_records', 0)} were parsed.",
        f"{upload.get('auth_failures', 0)} authentication failure records are present.",
    ]
    confirmed += [f["description"] for f in findings if f["classification"] == "confirmed_observation"][:5]
    suspicious = [f"{f['title']}: {f['description']}" for f in findings if f["classification"] == "suspicious_indicator"][:8]
    limitations = DEMO_NOTICE + " It restates the deterministic detections and adds no independent judgement."
    if upload.get("is_demo"):
        limitations += " This file is synthetic demonstration data."
    return {
        "summary": f"Rule-based summary of {upload.get('filename')}: {upload.get('suspicious_records', 0)} of {upload.get('total_records', 0)} records were flagged, producing {len(findings)} findings.",
        "confirmed_observations": confirmed,
        "suspicious_indicators": suspicious,
        "possible_explanations": list(dict.fromkeys(f["possible_explanation"] for f in findings))[:5],
        "unverified_hypotheses": ["Demonstration mode does not generate hypotheses. Configure an AI provider for reasoning beyond the fixed rules."],
        "authentication_activity": f"{upload.get('auth_failures', 0)} authentication failures were recorded.",
        "investigation_priorities": [f["title"] for f in findings[:5]] or ["No detection rule matched. Review the file manually if you expected findings."],
        "mitigation_steps": list(dict.fromkeys(f["recommendation"] for f in findings))[:6],
        "confidence": "low",
        "limitations": limitations,
    }
