"""Turns a stored upload into analysis results and security events, then deletes the raw file."""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import select

from ..config import get_settings
from ..database import session_scope
from ..models import LogAnalysisResult, LogUpload, SecurityEvent, utcnow
from .detections import AnalysisSummary, analyse
from .logparser import LogRecord, LogValidationError, parse_log, validate_and_decode

logger = logging.getLogger("sentinelcore.logs")
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _set_progress(upload_id: str, status: str, progress: int) -> None:
    with session_scope() as db:
        upload = db.get(LogUpload, upload_id)
        if upload:
            upload.status, upload.progress = status, progress


def _events_for(upload: LogUpload, records: list[LogRecord], summary: AnalysisSummary, limit: int) -> list[SecurityEvent]:
    """One aggregated event per finding, then individually significant records, up to the limit."""
    source = f"Log upload: {upload.filename}"[:120]
    events: list[SecurityEvent] = []
    fallback = summary.last_event or utcnow()
    for finding in summary.findings:
        events.append(SecurityEvent(
            workspace_id=upload.workspace_id,
            occurred_at=_finding_time(finding) or fallback,
            source=source,
            ingest_channel="upload",
            category=finding["category"],
            event_type="detection." + finding["id"].split("-")[0],
            source_ip=finding.get("source_ip"),
            username=(finding.get("usernames") or [None])[0],
            severity=finding["severity"],
            description=finding["description"],
            evidence={
                "finding_title": finding["title"],
                "classification": finding["classification"],
                "possible_explanation": finding["possible_explanation"],
                "record_count": finding["count"],
                "first_seen": finding["first_seen"],
                "last_seen": finding["last_seen"],
                "samples": finding["samples"],
                "usernames": finding.get("usernames", []),
            },
            is_demo=upload.is_demo,
            upload_id=upload.id,
        ))
    significant = sorted(
        (r for r in records if _RANK[r.severity] >= 2 and r.line_no in summary.flagged),
        key=lambda r: _RANK[r.severity], reverse=True,
    )
    for record in significant[: max(0, limit - len(events))]:
        events.append(SecurityEvent(
            workspace_id=upload.workspace_id,
            occurred_at=record.timestamp or fallback,
            source=source,
            ingest_channel="upload",
            category=record.category,
            event_type=record.event_type,
            source_ip=record.source_ip,
            destination_ip=record.destination_ip,
            username=record.username,
            severity=record.severity,
            description=(record.web_attack + ": " if record.web_attack else "") + (record.message or record.raw)[:900],
            evidence={"line": record.line_no, "raw": record.raw, "source_port": record.source_port, "destination_port": record.destination_port,
                      "timestamp_in_file": record.timestamp is not None},
            is_demo=upload.is_demo,
            upload_id=upload.id,
        ))
    return events


def _finding_time(finding: dict):
    from datetime import datetime

    value = finding.get("last_seen")
    return datetime.fromisoformat(value) if value else None


def process_upload(upload_id: str, path_str: str, extension: str) -> None:
    settings = get_settings()
    path = Path(path_str)
    try:
        _set_progress(upload_id, "processing", 10)
        text = validate_and_decode(path.read_bytes(), extension)
        _set_progress(upload_id, "processing", 30)
        outcome = parse_log(text, extension, settings.max_records_per_upload)
        _set_progress(upload_id, "processing", 60)
        summary = analyse(outcome.records)
        _set_progress(upload_id, "processing", 80)
        with session_scope() as db:
            upload = db.get(LogUpload, upload_id)
            if upload is None:
                return  # deleted while processing
            db.add(LogAnalysisResult(
                upload_id=upload.id,
                total_records=outcome.total_lines,
                parsed_records=len(outcome.records),
                unparsed_records=outcome.unparsed,
                suspicious_records=summary.suspicious,
                auth_failures=summary.auth_failures,
                fields_detected=outcome.fields_detected,
                severity_distribution=summary.severity_distribution,
                top_ips=summary.top_ips,
                timeline=summary.timeline,
                findings=summary.findings,
                repeated_events=summary.repeated,
                first_event_at=summary.first_event,
                last_event_at=summary.last_event,
            ))
            db.add_all(_events_for(upload, outcome.records, summary, settings.max_events_per_upload))
            upload.detected_format = outcome.detected_format
            upload.status, upload.progress, upload.completed_at = "completed", 100, utcnow()
    except LogValidationError as exc:
        _fail(upload_id, str(exc))
    except Exception:  # noqa: BLE001 - internals stay in the server log, not the UI
        logger.exception("Unexpected failure while processing upload %s", upload_id)
        _fail(upload_id, "The file could not be processed because of an internal error.")
    finally:
        path.unlink(missing_ok=True)


def _fail(upload_id: str, message: str) -> None:
    with session_scope() as db:
        upload = db.get(LogUpload, upload_id)
        if upload:
            upload.status, upload.error_message, upload.progress = "failed", message[:500], 100


def latest_result(db, upload_id: str) -> LogAnalysisResult | None:
    return db.scalar(select(LogAnalysisResult).where(LogAnalysisResult.upload_id == upload_id))
