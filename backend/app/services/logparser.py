"""Safe log parsing and normalisation. Uploaded content is treated purely as text and data.

Supported shapes: JSON documents and NDJSON (including CloudTrail-style `Records`, Windows event
exports and ECS-style nesting), CSV with a header row, syslog (RFC 3164 and 5424), Apache/Nginx
access logs, CEF, firewall key=value lines (iptables/UFW) and generic timestamped text.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote_plus

ALLOWED_EXTENSIONS = {".log", ".txt", ".csv", ".json"}
_BINARY_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "Windows executable"),
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"%PDF", "PDF document"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf", "7-Zip archive"),
    (b"SQLite format 3", "SQLite database"),
)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
MAX_LINE_CHARS = 16_384
MAX_RAW_KEPT = 600


class LogValidationError(ValueError):
    """The upload is not an acceptable log file. The message is safe to show to the user."""


@dataclass(slots=True)
class LogRecord:
    line_no: int
    raw: str
    timestamp: datetime | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    username: str | None = None
    message: str = ""
    event_type: str = "log.entry"
    category: str = "General"
    severity: str = "info"
    outcome: str | None = None  # auth_failure | auth_success | denied | privilege
    web_attack: str | None = None
    fields: tuple[str, ...] = ()


@dataclass
class ParseOutcome:
    detected_format: str
    records: list[LogRecord] = field(default_factory=list)
    total_lines: int = 0
    unparsed: int = 0
    fields_detected: list[str] = field(default_factory=list)


def validate_and_decode(data: bytes, extension: str) -> str:
    """Reject anything that is not plain text before any parsing happens."""
    if extension not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise LogValidationError(f"Unsupported file type. Allowed types: {allowed}.")
    if not data.strip():
        raise LogValidationError("The file is empty.")
    for signature, label in _BINARY_SIGNATURES:
        if data.startswith(signature):
            raise LogValidationError(f"The file content looks like a {label}, not a text log.")
    text: str | None = None
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise LogValidationError("The file could not be decoded as UTF-16 text.") from exc
    elif b"\x00" in data[:8192]:
        raise LogValidationError("The file contains binary data, so it cannot be analysed as a text log.")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("latin-1")
    sample = text[:8192]
    control = sum(1 for ch in sample if ord(ch) < 32 and ch not in "\r\n\t")
    if sample and control / len(sample) > 0.02:
        raise LogValidationError("The file contains too many control characters to be a text log.")
    return text


# ---------------------------------------------------------------------------------------------
# Value helpers
# ---------------------------------------------------------------------------------------------
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")


def clean_ip(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip().strip("[]")
    if not text or text in {"-", "::", "0.0.0.0", "N/A", "null", "None"}:  # nosec B104 - data comparison
        return None
    if text.count(":") == 1 and "." in text:  # ip:port
        text = text.split(":")[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"))


def is_internal_ip(ip: str) -> bool:
    """Organisation-internal space only. Python's is_private also covers documentation ranges."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == net.version and address in net for net in _INTERNAL_NETWORKS)


_ISO_PREFIX = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s?(?:Z|[+-]\d{2}:?\d{2}))?")
_DATE_FORMATS = (
    "%d/%b/%Y:%H:%M:%S %z",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%d/%m/%Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%b %d %Y %H:%M:%S",
    "%a %b %d %H:%M:%S %Y",
)


def parse_timestamp(value: object) -> datetime | None:
    """Timestamps without an offset are taken as UTC; the behaviour is documented in the UI."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if seconds > 1e14:
            seconds /= 1e6
        elif seconds > 1e11:
            seconds /= 1e3
        if 0 < seconds < 4e9:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        return None
    text = str(value).strip()
    if not text:
        return None
    if re.fullmatch(r"\d{9,16}(\.\d+)?", text):
        return parse_timestamp(float(text))
    match = _ISO_PREFIX.match(text)
    if match:
        candidate = match.group(0).replace(",", ".").replace(" ", "T", 1).replace(" ", "").replace("Z", "+00:00")
        candidate = re.sub(r"(\.\d{6})\d+", r"\1", candidate)
        try:
            parsed = datetime.fromisoformat(candidate)
            return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    for fmt in _DATE_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)  # noqa: DTZ007
            return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _to_port(value: object) -> int | None:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


# ---------------------------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------------------------
_AUTH_FAIL = re.compile(
    r"failed password|authentication fail|auth(?:entication)? failure|invalid user|login fail|failed login"
    r"|logon failure|bad password|invalid credentials|access denied for user|failed publickey|too many authentication"
    r"|incorrect password|login incorrect|FAILED LOGIN|\b4625\b",
    re.I,
)
_AUTH_OK = re.compile(
    r"accepted (?:password|publickey|keyboard)|login succe|successful login|logged in|session opened for user"
    r"|authentication succe|logon success|\b4624\b",
    re.I,
)
_PRIV = re.compile(
    r"sudo:.*COMMAND=|privilege[sd]? (?:escalat|assign)|added to .*(?:admin|sudo|wheel)|usermod .*-a?G"
    r"|\b(?:4672|4728|4732|4756)\b",
    re.I,
)
_DENIED = re.compile(r"\b(?:UFW BLOCK|DENY|DENIED|DROP(?:PED)?|BLOCK(?:ED)?|REJECT(?:ED)?)\b", re.I)
_MALWARE = re.compile(r"\b(?:malware|trojan|ransomware|virus detected|quarantin|c2 beacon|command and control)\b", re.I)
_WEB_ATTACKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQL injection pattern", re.compile(r"union(?:\s|\+|/\*.*?\*/)+select|'\s*or\s+'?1'?\s*=\s*'?1|;\s*drop\s+table|sleep\(\d+\)|information_schema", re.I)),
    ("Cross-site scripting pattern", re.compile(r"<script|javascript:|onerror\s*=|onload\s*=", re.I)),
    ("Path traversal pattern", re.compile(r"\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|/etc/shadow|win\.ini|boot\.ini", re.I)),
    ("Command injection pattern", re.compile(r";\s*(?:cat|wget|curl|bash|sh)\s|\|\s*(?:nc|bash|sh)\s|\$\(.*\)|cmd\.exe|powershell\.exe", re.I)),
    ("Sensitive file probe", re.compile(r"/\.env\b|/\.git/|/wp-config\.php|/\.aws/credentials|/id_rsa\b", re.I)),
)
_USER_PATTERNS = (
    re.compile(r"for (?:invalid user |illegal user )?(?P<u>[\w.@\\-]+) from", re.I),
    re.compile(r"\b(?:user|username|account|usr|suser|duser)[=:]\s*\"?(?P<u>[\w.@\\-]+)", re.I),
    re.compile(r"invalid user (?P<u>[\w.@\\-]+)", re.I),
    re.compile(r"sudo:\s+(?P<u>[\w.@\\-]+) :", re.I),
)
_SEVERITY_MAP = {
    "critical": "critical", "crit": "critical", "emerg": "critical", "emergency": "critical", "alert": "critical", "fatal": "critical",
    "high": "high", "error": "high", "err": "high", "severe": "high",
    "medium": "medium", "warning": "medium", "warn": "medium", "moderate": "medium",
    "low": "low", "notice": "low",
    "info": "info", "information": "info", "informational": "info", "debug": "info", "trace": "info",
}


def normalise_severity(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in _SEVERITY_MAP:
        return _SEVERITY_MAP[text]
    if re.fullmatch(r"\d{1,2}", text):  # CEF 0-10
        number = int(text)
        return "critical" if number >= 9 else "high" if number >= 7 else "medium" if number >= 4 else "low" if number >= 1 else "info"
    return None


_WEB_CONTEXT = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /|https?://", re.I)
_WEB_FIELDS = {"url", "uri", "request", "path", "cs-uri-stem", "cs-uri-query", "request_uri", "http.request", "url.original"}


def classify(record: LogRecord, structured_severity: str | None = None, web_context: bool = False) -> None:
    text = record.message or record.raw
    decoded = text
    if "%" in text or "+" in text:
        try:
            decoded = unquote_plus(text)
        except ValueError:
            decoded = text
    severity = "info"
    if _AUTH_FAIL.search(text):
        record.outcome, record.event_type, record.category, severity = "auth_failure", "auth.failure", "Authentication", "low"
    elif _AUTH_OK.search(text):
        record.outcome, record.event_type, record.category = "auth_success", "auth.success", "Authentication"
    elif _PRIV.search(text):
        record.outcome, record.event_type, record.category, severity = "privilege", "privilege.use", "Privilege Use", "medium"
    elif _DENIED.search(text):
        record.outcome, record.event_type, record.category, severity = "denied", "network.denied", "Network", "low"
    if _MALWARE.search(text):
        record.event_type, record.category, severity = "malware.detected", "Malware", "high"
    # Web signatures only apply to web requests: "sudo cat /etc/shadow" is not path traversal.
    if web_context or _WEB_CONTEXT.search(text):
        for label, pattern in _WEB_ATTACKS:
            if pattern.search(decoded):
                record.web_attack = label
                record.event_type, record.category, severity = "web.attack_pattern", "Web Application", "medium"
                break
    record.severity = structured_severity or severity
    if not record.username:
        for pattern in _USER_PATTERNS:
            match = pattern.search(text)
            if match:
                record.username = match.group("u")[:120]
                break
    if not record.source_ip:
        match = re.search(r"\bfrom\s+\[?([0-9a-fA-F:.]+)\]?", text)
        if match:
            record.source_ip = clean_ip(match.group(1))
    if not record.source_ip:
        match = _IPV4.search(text)
        if match:
            record.source_ip = clean_ip(match.group(0))


# ---------------------------------------------------------------------------------------------
# Structured records (JSON / CSV)
# ---------------------------------------------------------------------------------------------
_ALIASES = {
    "timestamp": ("timestamp", "@timestamp", "time", "datetime", "date", "ts", "eventtime", "event_time", "timecreated",
                  "timecreated.systemtime", "system.timecreated.systemtime", "created_at", "createdat", "logged", "generated", "start"),
    "source_ip": ("source_ip", "src_ip", "srcip", "src", "sourceip", "sourceipaddress", "source.ip", "client_ip", "clientip",
                  "client.ip", "remote_addr", "remoteaddr", "remote_ip", "ipaddress", "eventdata.ipaddress", "c-ip", "ip", "src_addr"),
    "destination_ip": ("destination_ip", "dst_ip", "dstip", "dst", "dest_ip", "destinationip", "destination.ip", "server_ip",
                       "server.ip", "s-ip", "dest", "dst_addr"),
    "source_port": ("source_port", "src_port", "srcport", "spt", "source.port", "sport"),
    "destination_port": ("destination_port", "dst_port", "dstport", "dest_port", "dpt", "destination.port", "dport", "port"),
    "username": ("username", "user", "user_name", "user.name", "account", "account_name", "targetusername", "eventdata.targetusername",
                 "useridentity.username", "useridentity.arn", "login", "subjectusername", "cs-username"),
    "message": ("message", "msg", "description", "event", "eventname", "action", "activity", "summary", "details", "request", "rule_name", "signature", "url", "uri", "path"),
    "severity": ("severity", "level", "priority", "log_level", "loglevel", "levelname", "alert_severity", "event.severity"),
    "outcome": ("outcome", "result", "status", "event.outcome", "action", "errorcode", "disposition"),
    "event_id": ("eventid", "event_id", "event.code", "system.eventid", "id_event"),
}


def _flatten(obj: dict, prefix: str = "", depth: int = 0) -> dict[str, object]:
    flat: dict[str, object] = {}
    for key, value in obj.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict) and depth < 5:
            flat.update(_flatten(value, f"{name}.", depth + 1))
        elif not isinstance(value, list):
            flat[name] = value
    return flat


def _pick(lowered: dict[str, object], alias: str) -> object | None:
    for name in _ALIASES[alias]:
        value = lowered.get(name)
        if value not in (None, "", "-"):
            return value
    return None


def _record_from_mapping(row: dict, line_no: int, raw: str) -> LogRecord | None:
    flat = _flatten(row)
    lowered = {str(key).strip().lower(): value for key, value in flat.items()}
    timestamp = parse_timestamp(_pick(lowered, "timestamp"))
    source_ip = clean_ip(_pick(lowered, "source_ip"))
    destination_ip = clean_ip(_pick(lowered, "destination_ip"))
    username = _pick(lowered, "username")
    message = _pick(lowered, "message")
    outcome = _pick(lowered, "outcome")
    event_id = _pick(lowered, "event_id")
    severity = normalise_severity(_pick(lowered, "severity"))
    if not any((timestamp, source_ip, destination_ip, message, event_id)):
        return None
    parts = [str(part) for part in (message, outcome if outcome != message else None) if part not in (None, "")]
    if event_id is not None:
        parts.append(f"EventID {event_id}")
    record = LogRecord(
        line_no=line_no,
        raw=raw[:MAX_RAW_KEPT],
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=_to_port(_pick(lowered, "source_port")),
        destination_port=_to_port(_pick(lowered, "destination_port")),
        username=str(username)[:120] if username not in (None, "") else None,
        message=" | ".join(parts)[:1000] or raw[:300],
        fields=tuple(sorted(lowered)),
    )
    classify(record, severity, web_context=bool(_WEB_FIELDS & set(lowered)))
    return record


def _parse_json_document(text: str) -> ParseOutcome | None:
    stripped = text.lstrip()
    if not stripped.startswith(("{", "[")):
        return None
    try:
        document = json.loads(stripped)
    except (json.JSONDecodeError, RecursionError):
        return None
    if isinstance(document, dict):
        for key in ("Records", "records", "events", "Events", "logs", "data", "items", "results", "hits"):
            if isinstance(document.get(key), list):
                document = document[key]
                break
        else:
            document = [document]
    if not isinstance(document, list):
        return None
    outcome = ParseOutcome(detected_format="json", total_lines=len(document))
    for index, row in enumerate(document, start=1):
        record = _record_from_mapping(row, index, json.dumps(row, default=str)) if isinstance(row, dict) else None
        if record:
            outcome.records.append(record)
        else:
            outcome.unparsed += 1
    return outcome


def _parse_csv(text: str) -> ParseOutcome:
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    if not reader.fieldnames or len(reader.fieldnames) < 2:
        raise LogValidationError("The CSV file needs a header row with at least two columns.")
    outcome = ParseOutcome(detected_format="csv")
    try:
        for index, row in enumerate(reader, start=2):
            outcome.total_lines += 1
            clean = {key: value for key, value in row.items() if key}
            raw = ",".join(str(value) for value in row.values() if value is not None)
            record = _record_from_mapping(clean, index, raw)
            if record:
                outcome.records.append(record)
            else:
                outcome.unparsed += 1
    except csv.Error as exc:
        raise LogValidationError(f"The CSV file is malformed near line {reader.line_num}.") from exc
    return outcome


# ---------------------------------------------------------------------------------------------
# Line-oriented text formats
# ---------------------------------------------------------------------------------------------
_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
_RFC5424 = re.compile(r"^<\d{1,3}>\d (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) \S+ \S+ (?:-|\[.*?\]) ?(?P<msg>.*)$")
_RFC3164 = re.compile(r"^(?:<\d{1,3}>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<app>[^\s:\[]+)(?:\[\d+\])?: (?P<msg>.*)$")
_CEF = re.compile(r"CEF:\d+\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|[^|]*\|(?P<sig>[^|]*)\|(?P<name>[^|]*)\|(?P<sev>[^|]*)\|(?P<ext>.*)$")
_KV = re.compile(r"\b([A-Za-z_][\w.-]*)=(\"[^\"]*\"|\S*)")


def _syslog_timestamp(value: str, now: datetime) -> datetime | None:
    """RFC 3164 has no year or zone: assume the current year in UTC, and last year if in the future."""
    try:
        parsed = datetime.strptime(f"{now.year} {' '.join(value.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    if parsed > now + timedelta(days=1):
        parsed = parsed.replace(year=now.year - 1)
    return parsed


def _kv_record(pairs: list[tuple[str, str]], record: LogRecord) -> None:
    mapping = {key.lower(): value.strip('"') for key, value in pairs}
    record.source_ip = record.source_ip or clean_ip(mapping.get("src") or mapping.get("srcip") or mapping.get("src_ip") or mapping.get("client") or mapping.get("rhost"))
    record.destination_ip = record.destination_ip or clean_ip(mapping.get("dst") or mapping.get("dstip") or mapping.get("dst_ip") or mapping.get("dhost"))
    record.source_port = record.source_port or _to_port(mapping.get("spt") or mapping.get("sport") or mapping.get("src_port"))
    record.destination_port = record.destination_port or _to_port(mapping.get("dpt") or mapping.get("dport") or mapping.get("dst_port"))
    username = mapping.get("user") or mapping.get("username") or mapping.get("suser") or mapping.get("duser")
    if username and not record.username:
        record.username = username[:120]
    record.fields = tuple(sorted(mapping))


def _parse_line(line: str, line_no: int, now: datetime) -> tuple[LogRecord | None, str]:
    raw = line[:MAX_LINE_CHARS]
    kept = raw[:MAX_RAW_KEPT]
    if raw.lstrip().startswith("{"):
        try:
            row = json.loads(raw)
        except (json.JSONDecodeError, RecursionError):
            row = None
        if isinstance(row, dict):
            return _record_from_mapping(row, line_no, raw), "ndjson"

    match = _CEF.search(raw)
    if match:
        extension = _KV.findall(match.group("ext"))
        record = LogRecord(line_no=line_no, raw=kept, message=f"{match.group('name')} ({match.group('vendor')} {match.group('product')})")
        _kv_record(extension, record)
        mapping = {key.lower(): value for key, value in extension}
        record.timestamp = parse_timestamp(mapping.get("rt") or mapping.get("end") or mapping.get("start"))
        if record.timestamp is None:
            head = raw[: match.start()].strip()
            syslog = re.match(r"(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})", head)
            record.timestamp = _syslog_timestamp(syslog.group(1), now) if syslog else parse_timestamp(head)
        classify(record, normalise_severity(match.group("sev")))
        return record, "cef"

    match = _ACCESS.match(raw)
    if match:
        status = int(match.group("status"))
        path = match.group("path")
        record = LogRecord(
            line_no=line_no, raw=kept, source_ip=clean_ip(match.group("ip")),
            timestamp=parse_timestamp(match.group("ts")),
            username=None if match.group("user") == "-" else match.group("user")[:120],
            message=f"{match.group('method')} {path} -> {status}",
            fields=("client_ip", "user", "timestamp", "method", "path", "status", "size", "referrer", "user_agent"),
        )
        record.category, record.event_type = "Web Application", "web.request"
        classify(record)
        if record.category != "Web Application":
            record.category = "Web Application"
        if record.web_attack is None:
            record.event_type = "web.request"
            record.outcome = None
            record.severity = "info"
            if status in {401, 403} and re.search(r"log[-_]?in|signin|auth|admin", path, re.I):
                record.outcome, record.event_type, record.severity = "auth_failure", "auth.failure", "low"
            elif status >= 500:
                record.event_type, record.severity = "web.server_error", "low"
        return record, "web_access"

    match = _RFC5424.match(raw) or _RFC3164.match(raw)
    if match:
        rfc5424 = raw.startswith("<") and raw[raw.index(">") + 1:raw.index(">") + 2].isdigit()
        timestamp = parse_timestamp(match.group("ts")) if rfc5424 else _syslog_timestamp(match.group("ts"), now)
        message = match.group("msg")
        record = LogRecord(line_no=line_no, raw=kept, timestamp=timestamp, message=f"{match.group('app')}: {message}"[:1000],
                           fields=("timestamp", "host", "application", "message"))
        pairs = _KV.findall(message)
        if pairs:
            _kv_record(pairs, record)
            record.fields = tuple(sorted({"timestamp", "host", "application", "message", *record.fields}))
        classify(record)
        return record, "syslog"

    pairs = _KV.findall(raw)
    timestamp_match = _ISO_PREFIX.search(raw)
    has_ip = _IPV4.search(raw)
    if len(pairs) >= 2 or timestamp_match or has_ip:
        record = LogRecord(line_no=line_no, raw=kept, message=raw[:1000])
        if pairs:
            _kv_record(pairs, record)
            mapping = {key.lower(): value.strip('"') for key, value in pairs}
            record.timestamp = parse_timestamp(mapping.get("timestamp") or mapping.get("time") or mapping.get("ts"))
            structured = normalise_severity(mapping.get("level") or mapping.get("severity"))
        else:
            structured = None
        if record.timestamp is None and timestamp_match:
            record.timestamp = parse_timestamp(timestamp_match.group(0))
        classify(record, structured)
        return record, "key_value" if len(pairs) >= 2 else "text"
    return None, "unparsed"


def _parse_lines(text: str, max_records: int) -> ParseOutcome:
    now = datetime.now(timezone.utc)
    outcome = ParseOutcome(detected_format="text")
    counts: dict[str, int] = {}
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        outcome.total_lines += 1
        if outcome.total_lines > max_records:
            raise LogValidationError(f"The file has more than {max_records:,} records, which is over the processing limit.")
        record, kind = _parse_line(line, line_no, now)
        if record:
            outcome.records.append(record)
            counts[kind] = counts.get(kind, 0) + 1
        else:
            outcome.unparsed += 1
    if counts:
        outcome.detected_format = max(counts, key=counts.get)
    return outcome


def parse_log(text: str, extension: str, max_records: int = 500_000) -> ParseOutcome:
    if extension == ".csv":
        outcome = _parse_csv(text)
    else:
        outcome = _parse_json_document(text) if extension == ".json" else None
        if outcome is None and extension == ".json" and text.lstrip()[:1] == "[":
            raise LogValidationError("The file is not valid JSON.")
        if outcome is None:
            outcome = _parse_lines(text, max_records)
            if extension == ".json" and outcome.detected_format != "ndjson":
                raise LogValidationError("The file is not valid JSON or newline-delimited JSON.")
    if outcome.total_lines > max_records:
        raise LogValidationError(f"The file has more than {max_records:,} records, which is over the processing limit.")
    if not outcome.records:
        raise LogValidationError("No recognisable log records were found in this file.")
    discovered: set[str] = set()
    for record in outcome.records[:2000]:
        discovered.update(record.fields)
    outcome.fields_detected = sorted(discovered)[:80]
    return outcome
