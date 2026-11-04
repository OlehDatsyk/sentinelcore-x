"""Deterministic detections over parsed records.

Findings separate what the file shows from what it might mean: a count is a confirmed observation,
while "this looks like brute forcing" is a suspicious indicator. No detection claims an attack
occurred. Every threshold is written into the finding so an analyst can judge it.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from .logparser import SEVERITY_ORDER, LogRecord, is_internal_ip

BRUTE_FORCE_THRESHOLD = 10
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
SPRAY_USER_THRESHOLD = 5
SUCCESS_AFTER_FAILURE_THRESHOLD = 5
SUCCESS_AFTER_FAILURE_WINDOW = timedelta(minutes=30)
PORT_SCAN_THRESHOLD = 15
PORT_SCAN_WINDOW = timedelta(minutes=10)
REPEAT_MIN_COUNT = 10


@dataclass
class AnalysisSummary:
    total: int
    suspicious: int
    auth_failures: int
    severity_distribution: dict[str, int]
    top_ips: list[dict]
    timeline: list[dict]
    findings: list[dict]
    repeated: list[dict]
    first_event: datetime | None
    last_event: datetime | None
    flagged: set[int]


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _samples(records: list[LogRecord], limit: int = 5) -> list[dict]:
    return [{"line": r.line_no, "text": r.raw[:400]} for r in records[:limit]]


def _time_range(records: list[LogRecord]) -> tuple[str | None, str | None]:
    stamps = [r.timestamp for r in records if r.timestamp]
    return (_iso(min(stamps)), _iso(max(stamps))) if stamps else (None, None)


def _finding(key: str, title: str, severity: str, classification: str, category: str, description: str, why: str,
             recommendation: str, records: list[LogRecord], **extra) -> dict:
    first, last = _time_range(records)
    return {
        "id": key,
        "title": title,
        "severity": severity,
        "classification": classification,
        "category": category,
        "description": description,
        "possible_explanation": why,
        "recommendation": recommendation,
        "count": len(records),
        "first_seen": first,
        "last_seen": last,
        "samples": _samples(records),
        **extra,
    }


def _max_in_window(stamps: list[datetime], window: timedelta) -> int:
    best = start = 0
    for end in range(len(stamps)):
        while stamps[end] - stamps[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _detect_auth(records: list[LogRecord], flagged: set[int]) -> list[dict]:
    findings: list[dict] = []
    failures: dict[str, list[LogRecord]] = defaultdict(list)
    for record in records:
        if record.outcome == "auth_failure" and record.source_ip:
            failures[record.source_ip].append(record)

    for ip, items in failures.items():
        stamps = sorted(r.timestamp for r in items if r.timestamp)
        peak = _max_in_window(stamps, BRUTE_FORCE_WINDOW) if stamps else 0
        users = Counter(r.username for r in items if r.username)
        if peak >= BRUTE_FORCE_THRESHOLD:
            flagged.update(r.line_no for r in items)
            findings.append(_finding(
                f"repeated-auth-failures-{ip}", f"Repeated authentication failures from {ip}", "high", "suspicious_indicator", "Authentication",
                f"{len(items)} failed authentication records from {ip}, peaking at {peak} within 10 minutes (threshold {BRUTE_FORCE_THRESHOLD}).",
                "Consistent with password guessing, but a misconfigured service or a user with a stale credential can produce the same pattern.",
                f"Check whether {ip} is expected to reach this service, review the targeted accounts, and consider rate limiting or blocking if it is not.",
                items, source_ip=ip, usernames=[u for u, _ in users.most_common(10)], peak_in_window=peak,
            ))
        if len(users) >= SPRAY_USER_THRESHOLD:
            flagged.update(r.line_no for r in items)
            findings.append(_finding(
                f"many-accounts-{ip}", f"Failures across {len(users)} accounts from {ip}", "high", "suspicious_indicator", "Authentication",
                f"{ip} failed to authenticate as {len(users)} different usernames (threshold {SPRAY_USER_THRESHOLD}).",
                "Consistent with password spraying or username enumeration. A shared NAT gateway or SSO proxy can also look like this.",
                "Identify whether this address is a shared gateway. If not, check the listed accounts for subsequent successful logins.",
                items, source_ip=ip, usernames=[u for u, _ in users.most_common(15)],
            ))

    ordered = sorted((r for r in records if r.timestamp and r.source_ip and r.outcome in {"auth_failure", "auth_success"}), key=lambda r: r.timestamp)
    recent: dict[str, list[LogRecord]] = defaultdict(list)
    reported: set[tuple[str, str | None]] = set()
    for record in ordered:
        history = recent[record.source_ip]
        if record.outcome == "auth_failure":
            history.append(record)
            continue
        relevant = [r for r in history if record.timestamp - r.timestamp <= SUCCESS_AFTER_FAILURE_WINDOW]
        key = (record.source_ip, record.username)
        if len(relevant) >= SUCCESS_AFTER_FAILURE_THRESHOLD and key not in reported:
            reported.add(key)
            involved = [*relevant, record]
            flagged.update(r.line_no for r in involved)
            account = record.username or "an unknown account"
            findings.append(_finding(
                f"success-after-failures-{record.source_ip}-{record.username}", f"Successful login after {len(relevant)} failures from {record.source_ip}",
                "critical", "suspicious_indicator", "Authentication",
                f"{record.source_ip} logged in as {account} after {len(relevant)} failures within 30 minutes.",
                "May indicate a guessed credential. It may also be a legitimate user who mistyped a password several times.",
                f"Confirm with the owner of {account} whether this login was theirs. If it cannot be confirmed, reset the credential, revoke sessions and review activity after the login.",
                [*involved[-5:]], source_ip=record.source_ip, usernames=[account], failures_before_success=len(relevant),
            ))
    return findings


def _detect_network(records: list[LogRecord], flagged: set[int]) -> list[dict]:
    findings: list[dict] = []
    by_source: dict[str, list[LogRecord]] = defaultdict(list)
    for record in records:
        if record.source_ip and record.destination_port:
            by_source[record.source_ip].append(record)
    for ip, items in by_source.items():
        stamped = sorted((r for r in items if r.timestamp), key=lambda r: r.timestamp)
        start = 0
        window_ports: Counter[int] = Counter()
        peak = 0
        for record in stamped:
            window_ports[record.destination_port] += 1
            while record.timestamp - stamped[start].timestamp > PORT_SCAN_WINDOW:
                old = stamped[start].destination_port
                window_ports[old] -= 1
                if not window_ports[old]:
                    del window_ports[old]
                start += 1
            peak = max(peak, len(window_ports))
        if peak >= PORT_SCAN_THRESHOLD:
            denied = [r for r in items if r.outcome == "denied"]
            flagged.update(r.line_no for r in items)
            findings.append(_finding(
                f"many-ports-{ip}", f"Connections to {peak} destination ports from {ip}", "medium", "suspicious_indicator", "Network",
                f"{ip} reached {peak} distinct destination ports within 10 minutes (threshold {PORT_SCAN_THRESHOLD}); {len(denied)} of its {len(items)} records were denied.",
                "Consistent with port scanning. Vulnerability scanners and some monitoring tools behave the same way.",
                f"Check whether {ip} is an authorised scanner. If not, review any allowed connections from it and restrict exposure at the perimeter.",
                items, source_ip=ip, distinct_ports=peak, denied=len(denied),
            ))
    return findings


def _detect_web(records: list[LogRecord], flagged: set[int]) -> list[dict]:
    grouped: dict[tuple[str, str], list[LogRecord]] = defaultdict(list)
    for record in records:
        if record.web_attack:
            grouped[(record.web_attack, record.source_ip or "unknown source")].append(record)
    findings = []
    for (label, ip), items in grouped.items():
        flagged.update(r.line_no for r in items)
        findings.append(_finding(
            f"web-{label}-{ip}".replace(" ", "-").lower(), f"{label} in requests from {ip}", "high" if len(items) >= 5 else "medium",
            "suspicious_indicator", "Web Application",
            f"{_count(len(items), 'record')} from {ip} matched the signature for: {label.lower()}.",
            "These are attack-like strings, which show an attempt at most and not successful exploitation. Security scanners and penetration tests produce them too.",
            "Review the response codes and application logs for these requests, and confirm input validation or WAF coverage for the targeted paths.",
            items, source_ip=ip,
        ))
    return findings


def _detect_other(records: list[LogRecord], flagged: set[int]) -> list[dict]:
    findings = []
    privileged = [r for r in records if r.outcome == "privilege"]
    if privileged:
        flagged.update(r.line_no for r in privileged)
        users = Counter(r.username for r in privileged if r.username)
        findings.append(_finding(
            "privilege-use", f"{_count(len(privileged), 'privileged action')} recorded", "medium", "confirmed_observation", "Privilege Use",
            f"The file records {_count(len(privileged), 'privilege-related action')} by {_count(len(users), 'account') if users else 'an unknown number of accounts'}.",
            "Often routine administration. It becomes significant when the account or timing is unexpected.",
            "Review the commands and accounts against expected administrative activity.",
            privileged, usernames=[u for u, _ in users.most_common(10)],
        ))
    malware = [r for r in records if r.event_type == "malware.detected"]
    if malware:
        flagged.update(r.line_no for r in malware)
        findings.append(_finding(
            "malware-references", f"{_count(len(malware), 'malware-related record')}", "high", "confirmed_observation", "Malware",
            f"{len(malware)} records contain malware or quarantine terminology, as logged by the originating tool.",
            "The log text reports a detection. This platform has not independently verified it.",
            "Check the originating security tool for disposition, and isolate affected hosts if the detection was not remediated.",
            malware,
        ))
    severe = [r for r in records if r.severity in {"critical", "high"} and r.line_no not in flagged]
    if severe:
        flagged.update(r.line_no for r in severe)
        findings.append(_finding(
            "source-severity", f"{_count(len(severe), 'record')} marked high or critical by the source", "high", "confirmed_observation", "Source Alert",
            f"The originating system assigned high or critical severity to {len(severe)} records not covered by other detections.",
            "This is the source system's rating, and its scale may differ from this platform's.",
            "Triage these records in order of severity.",
            severe,
        ))
    with_ip = [r.source_ip for r in records if r.source_ip]
    if len(with_ip) >= 100:
        ip, count = Counter(with_ip).most_common(1)[0]
        if count / len(with_ip) >= 0.5:
            items = [r for r in records if r.source_ip == ip]
            findings.append(_finding(
                f"dominant-source-{ip}", f"{ip} accounts for {round(100 * count / len(with_ip))}% of traffic", "low", "confirmed_observation", "Traffic",
                f"{count} of {len(with_ip)} records with a source address came from {ip}.",
                "Could be a load balancer, a monitoring system or automated traffic.",
                "Confirm what this address is. Add it to your asset inventory if it is expected.",
                items, source_ip=ip,
            ))
    return findings


_TEMPLATE_SUBS = (
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<ip>"),
    (re.compile(r"\b[0-9a-f]{8,}\b", re.I), "<hex>"),
    (re.compile(r"\b\d+\b"), "<n>"),
)


def _template(message: str) -> str:
    text = message[:200]
    for pattern, replacement in _TEMPLATE_SUBS:
        text = pattern.sub(replacement, text)
    return text


def _repeated(records: list[LogRecord]) -> list[dict]:
    counts: Counter[str] = Counter(_template(r.message or r.raw) for r in records)
    return [{"template": template, "count": count} for template, count in counts.most_common(10) if count >= REPEAT_MIN_COUNT]


def _timeline(records: list[LogRecord], flagged: set[int]) -> list[dict]:
    stamped = [r for r in records if r.timestamp]
    if not stamped:
        return []
    first = min(r.timestamp for r in stamped)
    last = max(r.timestamp for r in stamped)
    span = max((last - first).total_seconds(), 1)
    step = next((s for s in (60, 300, 900, 3600, 21600, 86400, 604800) if span / s <= 60), 2592000)
    buckets: dict[int, dict] = {}
    for record in stamped:
        key = int(record.timestamp.timestamp()) // step * step
        bucket = buckets.setdefault(key, {"total": 0, "suspicious": 0, "auth_failures": 0})
        bucket["total"] += 1
        bucket["suspicious"] += record.line_no in flagged
        bucket["auth_failures"] += record.outcome == "auth_failure"
    return [{"ts": key, "step": step, **value} for key, value in sorted(buckets.items())]


def _top_ips(records: list[LogRecord], flagged: set[int]) -> list[dict]:
    stats: dict[str, dict] = {}
    for record in records:
        for ip, role in ((record.source_ip, "source"), (record.destination_ip, "destination")):
            if not ip:
                continue
            item = stats.setdefault(ip, {"ip": ip, "records": 0, "auth_failures": 0, "suspicious": 0, "as_source": 0, "as_destination": 0, "internal": is_internal_ip(ip)})
            item["records"] += 1
            item[f"as_{role}"] += 1
            if role == "source":
                item["auth_failures"] += record.outcome == "auth_failure"
                item["suspicious"] += record.line_no in flagged
    return sorted(stats.values(), key=lambda s: (s["suspicious"], s["records"]), reverse=True)[:50]


def analyse(records: list[LogRecord]) -> AnalysisSummary:
    flagged: set[int] = set()
    findings = [*_detect_auth(records, flagged), *_detect_network(records, flagged), *_detect_web(records, flagged), *_detect_other(records, flagged)]
    rank = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}
    findings.sort(key=lambda f: (rank[f["severity"]], -f["count"]))

    # Single records flagged by a finding rise to at least medium. The finding itself carries the
    # higher severity, since one failed login is not a critical event on its own.
    distribution = dict.fromkeys(SEVERITY_ORDER, 0)
    for record in records:
        if record.line_no in flagged and rank[record.severity] > rank["medium"]:
            record.severity = "medium"
        distribution[record.severity] += 1

    stamps = [r.timestamp for r in records if r.timestamp]
    return AnalysisSummary(
        total=len(records),
        suspicious=len(flagged),
        auth_failures=sum(1 for r in records if r.outcome == "auth_failure"),
        severity_distribution=distribution,
        top_ips=_top_ips(records, flagged),
        timeline=_timeline(records, flagged),
        findings=findings[:60],
        repeated=_repeated(records),
        first_event=min(stamps) if stamps else None,
        last_event=max(stamps) if stamps else None,
        flagged=flagged,
    )
