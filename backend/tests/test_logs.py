from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.config import get_settings
from app.routers.logs import safe_filename
from app.services import sample_logs
from app.services.detections import analyse
from app.services.logparser import LogValidationError, parse_log, parse_timestamp, validate_and_decode
from conftest import API

BASE = datetime(2026, 10, 28, 6, 0, tzinfo=timezone.utc)
SAMPLE_DIR = Path(__file__).resolve().parents[2] / "sample_data"


def _ids(findings) -> str:
    return " ".join(f["id"] for f in findings)


def test_ssh_log_parsing_and_detection():
    outcome = parse_log(sample_logs.ssh_auth_log(BASE), ".log")
    assert outcome.detected_format == "syslog"
    assert outcome.unparsed == 0
    failed = [r for r in outcome.records if r.outcome == "auth_failure"]
    assert len(failed) == 64 + 27
    assert failed[0].source_ip == "203.0.113.45" and failed[0].username == "root"
    assert failed[0].timestamp is not None
    summary = analyse(outcome.records)
    ids = _ids(summary.findings)
    assert "repeated-auth-failures-203.0.113.45" in ids
    assert "many-accounts-198.51.100.23" in ids
    assert "success-after-failures-203.0.113.45-svc_backup" in ids
    assert "privilege-use" in ids
    success = next(f for f in summary.findings if f["id"].startswith("success-after"))
    assert success["severity"] == "critical" and success["classification"] == "suspicious_indicator"
    assert "may" in success["possible_explanation"].lower()


def test_nginx_access_log_parsing_and_web_detection():
    outcome = parse_log(sample_logs.nginx_access_log(BASE), ".log")
    assert outcome.detected_format == "web_access"
    summary = analyse(outcome.records)
    titles = " ".join(f["title"] for f in summary.findings)
    assert "SQL injection pattern" in titles and "Path traversal pattern" in titles and "Sensitive file probe" in titles
    admin = [r for r in outcome.records if r.outcome == "auth_failure"]
    assert len(admin) == 26 and admin[0].source_ip == "198.51.100.23"
    benign = [r for r in outcome.records if r.source_ip.startswith("10.20.8.")]
    assert all(r.web_attack is None and r.severity in {"info", "low"} for r in benign)


def test_firewall_csv_port_sweep():
    outcome = parse_log(sample_logs.firewall_csv(BASE), ".csv")
    assert outcome.detected_format == "csv"
    assert {"src_ip", "dst_ip", "dst_port", "action"} <= set(outcome.fields_detected)
    denied = [r for r in outcome.records if r.outcome == "denied"]
    assert len(denied) == 22 and denied[0].destination_port
    summary = analyse(outcome.records)
    sweep = next(f for f in summary.findings if f["id"] == "many-ports-198.51.100.88")
    assert sweep["distinct_ports"] == 22 and sweep["severity"] == "medium"


def test_windows_security_json_nested_fields():
    outcome = parse_log(sample_logs.windows_security_json(BASE), ".json")
    assert outcome.detected_format == "json"
    assert outcome.total_lines == 75
    failures = [r for r in outcome.records if r.outcome == "auth_failure"]
    assert len(failures) == 22
    assert failures[0].username == "administrator" and failures[0].source_ip == "10.20.3.77"
    assert any(r.outcome == "privilege" for r in outcome.records)
    assert "success-after-failures" in _ids(analyse(outcome.records).findings)


def test_cef_parsing():
    outcome = parse_log(sample_logs.cef_log(BASE), ".txt")
    assert outcome.detected_format == "cef"
    beacon = next(r for r in outcome.records if "beacon" in r.message)
    assert beacon.severity == "critical" and beacon.source_ip == "10.20.6.14" and beacon.destination_ip == "192.0.2.14"
    assert any(r.event_type == "malware.detected" for r in outcome.records)


def test_ndjson_and_cloudtrail_shapes():
    ndjson = "\n".join(json.dumps({"timestamp": "2026-10-28T06:00:00Z", "src_ip": "198.51.100.1", "msg": "login failed", "user": "bob"}) for _ in range(3))
    outcome = parse_log(ndjson, ".json")
    assert outcome.detected_format == "ndjson" and len(outcome.records) == 3 and outcome.records[0].outcome == "auth_failure"
    trail = json.dumps({"Records": [{"eventTime": "2026-10-28T06:00:00Z", "eventName": "ConsoleLogin", "sourceIPAddress": "198.51.100.2", "userIdentity": {"userName": "carol"}}]})
    record = parse_log(trail, ".json").records[0]
    assert record.username == "carol" and record.source_ip == "198.51.100.2"


def test_iptables_key_value_line():
    line = "Oct 28 06:00:00 fw kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.7 DST=10.0.0.5 PROTO=TCP SPT=4444 DPT=22\n"
    record = parse_log(line, ".log").records[0]
    assert record.source_ip == "198.51.100.7" and record.destination_ip == "10.0.0.5" and record.destination_port == 22 and record.outcome == "denied"


@pytest.mark.parametrize("value", ["2026-10-28T06:00:00Z", "2026-10-28 06:00:00", "28/Oct/2026:06:00:00 +0000", "1793167200", 1793167200000])
def test_timestamp_formats(value):
    parsed = parse_timestamp(value)
    assert parsed is not None and parsed.year == 2026 and parsed.tzinfo is not None


def test_web_signatures_do_not_fire_on_shell_commands():
    line = "Oct 28 06:00:00 h sudo:  bob : TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow\n"
    record = parse_log(line, ".log").records[0]
    assert record.web_attack is None and record.outcome == "privilege"
    assert not [f for f in analyse([record]).findings if f["category"] == "Web Application"]


def test_web_signatures_fire_on_structured_url_fields():
    row = json.dumps({"timestamp": "2026-10-28T06:00:00Z", "src_ip": "198.51.100.1", "url": "/download?file=../../etc/passwd"})
    assert parse_log(row, ".json").records[0].web_attack == "Path traversal pattern"


def test_internal_label_excludes_documentation_and_public_ranges():
    from app.services.logparser import is_internal_ip

    assert is_internal_ip("10.1.2.3") and is_internal_ip("172.16.0.1") and is_internal_ip("192.168.1.1") and is_internal_ip("::1")
    assert not is_internal_ip("203.0.113.45") and not is_internal_ip("172.32.0.1") and not is_internal_ip("8.8.8.8") and not is_internal_ip("nonsense")
    summary = analyse(parse_log(sample_logs.ssh_auth_log(BASE), ".log").records)
    by_ip = {item["ip"]: item for item in summary.top_ips}
    assert by_ip["203.0.113.45"]["internal"] is False


def test_finding_text_uses_correct_singular():
    line = '192.0.2.1 - - [28/Oct/2026:06:00:00 +0000] "GET /.env HTTP/1.1" 404 5 "-" "-"\n'
    finding = analyse(parse_log(line, ".log").records).findings[0]
    assert finding["description"].startswith("1 record from")


def test_a_few_failures_do_not_trigger_a_finding():
    lines = "\n".join(f"Oct 28 06:00:0{i} h sshd[1]: Failed password for bob from 198.51.100.9 port 4000 ssh2" for i in range(3))
    summary = analyse(parse_log(lines, ".log").records)
    assert summary.findings == [] and summary.auth_failures == 3 and summary.suspicious == 0


def test_unparseable_lines_are_counted_and_reported():
    text = "Oct 28 06:00:00 h app: started\nthis is just some prose\nmore prose without structure\n"
    outcome = parse_log(text, ".log")
    assert len(outcome.records) == 1 and outcome.unparsed == 2


@pytest.mark.parametrize("data,extension,message", [
    (b"", ".log", "empty"),
    (b"MZ\x90\x00binary", ".log", "executable"),
    (b"\x7fELF\x02\x01", ".txt", "executable"),
    (b"PK\x03\x04abc", ".csv", "ZIP"),
    (b"abc\x00def", ".log", "binary"),
    (b"data", ".exe", "Unsupported"),
    (bytes(range(1, 9)) * 100, ".log", "control characters"),
])
def test_invalid_content_rejected(data, extension, message):
    with pytest.raises(LogValidationError, match=message):
        validate_and_decode(data, extension)


def test_utf16_windows_export_is_decoded():
    assert "Failed" in validate_and_decode("Failed password".encode("utf-16"), ".log")


def test_malformed_json_rejected():
    with pytest.raises(LogValidationError):
        parse_log("[{not json", ".json")
    with pytest.raises(LogValidationError):
        parse_log('{"a": ' * 100000, ".json")


def test_csv_without_header_rejected():
    with pytest.raises(LogValidationError, match="header"):
        parse_log("justonecolumn\nvalue\n", ".csv")


def test_no_recognisable_records_rejected():
    with pytest.raises(LogValidationError, match="No recognisable"):
        parse_log("nothing useful\nat all here\n", ".txt")


def test_record_limit_enforced():
    with pytest.raises(LogValidationError, match="limit"):
        parse_log("\n".join(f"Oct 28 06:00:00 h app: line {i}" for i in range(20)), ".log", max_records=10)


@pytest.mark.parametrize("raw,expected", [
    ("../../../etc/passwd.log", "passwd.log"),
    ("..\\..\\windows\\system32\\evil.log", "evil.log"),
    ("/abs/path/file.txt", "file.txt"),
    ("na<me>&\"quote'.csv", "na_me___quote_.csv"),
    ("", "upload.log"),
    ("....", "upload.log"),
])
def test_filename_sanitised(raw, expected):
    assert safe_filename(raw) == expected


def _upload(client, name="auth.log", data: bytes | None = None):
    data = sample_logs.ssh_auth_log(BASE).encode() if data is None else data
    return client.post(f"{API}/logs/uploads", files={"file": (name, data)})


def test_upload_end_to_end_saves_results_and_events(owner):
    response = _upload(owner)
    assert response.status_code == 202
    upload_id = response.json()["id"]
    detail = owner.get(f"{API}/logs/uploads/{upload_id}").json()
    assert detail["status"] == "completed" and detail["detected_format"] == "syslog" and len(detail["sha256"]) == 64
    result = detail["result"]
    assert result["total_records"] == result["parsed_records"] and result["suspicious_records"] > 0
    assert result["timeline"] and result["top_ips"][0]["ip"] == "203.0.113.45"
    assert sum(result["severity_distribution"].values()) == result["parsed_records"]
    events = owner.get(f"{API}/events", params={"upload_id": upload_id, "page_size": 100}).json()
    assert events["total"] > 0 and all(e["ingest_channel"] == "upload" and e["is_demo"] is False for e in events["items"])
    assert owner.get(f"{API}/logs/uploads", params={"status": "completed"}).json()["total"] == 1


def test_raw_upload_is_deleted_after_processing(owner):
    _upload(owner)
    assert list(get_settings().upload_dir.glob("*.upload")) == []


@pytest.mark.parametrize("name,data,status", [
    ("malware.exe", b"MZ\x90", 415),
    ("evil.php", b"<?php system('x'); ?>", 415),
    ("archive.zip", b"PK\x03\x04", 415),
    ("disguised.log", b"MZ\x90\x00\x03", 422),
    ("disguised.csv", b"\x7fELF\x02", 422),
    ("empty.log", b"", 422),
])
def test_invalid_uploads_rejected(owner, name, data, status):
    assert _upload(owner, name, data).status_code == status
    assert owner.get(f"{API}/logs/uploads").json()["total"] == 0
    assert list(get_settings().upload_dir.glob("*.upload")) == []


def test_oversize_upload_rejected(owner, monkeypatch):
    monkeypatch.setattr(get_settings(), "max_upload_mb", 1)
    assert _upload(owner, "big.log", b"a" * (2 * 1024 * 1024)).status_code == 413
    assert list(get_settings().upload_dir.glob("*.upload")) == []


def test_path_traversal_filename_cannot_escape(owner):
    response = _upload(owner, "../../../../evil.log")
    assert response.status_code == 202
    assert response.json()["filename"] == "evil.log"
    assert not (get_settings().data_dir.parent / "evil.log").exists()


def test_processing_failure_is_reported_not_raised(owner):
    response = _upload(owner, "prose.txt", b"nothing useful\nat all here\n")
    assert response.status_code == 202
    detail = owner.get(f"{API}/logs/uploads/{response.json()['id']}").json()
    assert detail["status"] == "failed" and "No recognisable" in detail["error_message"] and detail["result"] is None


def test_html_in_log_is_stored_verbatim_as_data(owner):
    line = b'192.0.2.1 - - [28/Oct/2026:06:00:00 +0000] "GET /x?q=<script>alert(1)</script> HTTP/1.1" 200 5 "-" "-"\n'
    upload_id = _upload(owner, "x.log", line).json()["id"]
    events = owner.get(f"{API}/events", params={"upload_id": upload_id}).json()["items"]
    assert any("<script>" in e["description"] for e in events)


def test_export_csv_json_and_formula_injection_guard(owner):
    line = b'Oct 28 06:00:00 h app: =cmd|calc malware detected from 198.51.100.9\n'
    upload_id = _upload(owner, "f.log", line).json()["id"]
    csv_body = owner.get(f"{API}/logs/uploads/{upload_id}/export", params={"format": "csv"})
    assert csv_body.status_code == 200 and "severity,classification" in csv_body.text
    assert owner.get(f"{API}/logs/uploads/{upload_id}/export", params={"format": "json"}).json()["id"] == upload_id
    assert owner.get(f"{API}/logs/uploads/{upload_id}/export", params={"format": "xml"}).status_code == 422

    from app.utils import csv_safe

    assert csv_safe("=1+1") == "'=1+1" and csv_safe("+x") == "'+x" and csv_safe("@x") == "'@x" and csv_safe("safe") == "safe"


def test_delete_upload_removes_its_events(owner):
    upload_id = _upload(owner).json()["id"]
    assert owner.get(f"{API}/events").json()["total"] > 0
    assert owner.delete(f"{API}/logs/uploads/{upload_id}").status_code == 204
    assert owner.get(f"{API}/events").json()["total"] == 0


@pytest.mark.parametrize("name,fmt", [("ssh_auth.log", "syslog"), ("nginx_access.log", "web_access"), ("firewall.csv", "csv"), ("windows_security.json", "json"), ("security_alerts_cef.txt", "cef")])
def test_shipped_sample_files_all_process(owner, name, fmt):
    response = _upload(owner, name, (SAMPLE_DIR / name).read_bytes())
    detail = owner.get(f"{API}/logs/uploads/{response.json()['id']}").json()
    assert detail["status"] == "completed" and detail["detected_format"] == fmt and detail["result"]["findings"]
