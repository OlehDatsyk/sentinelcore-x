"""Background execution and periodic maintenance. A small thread pool suits one-process deployment."""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import timedelta

from sqlalchemy import delete, select

from ..config import get_settings
from ..database import session_scope
from ..models import LogUpload, PasswordResetToken, SecurityEvent, UserSession, Workspace, utcnow

logger = logging.getLogger("sentinelcore.worker")
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="sc-worker")
_lock = threading.Lock()
_pending = 0
_failures = 0
_last_job_at = None
_stop = threading.Event()


def submit(job: Callable[..., None], *args) -> None:
    """Queue a job. In the test environment jobs run inline so results can be asserted directly."""
    global _pending
    if get_settings().environment == "test":
        _run(job, args)
        return
    with _lock:
        _pending += 1
    _pool.submit(_tracked, job, args)


def _run(job: Callable[..., None], args: tuple) -> None:
    global _failures, _last_job_at
    try:
        job(*args)
    except Exception:  # noqa: BLE001 - a failing job must not kill the worker thread
        with _lock:
            _failures += 1
        logger.exception("Background job failed: %s", getattr(job, "__name__", "job"))
    finally:
        with _lock:
            _last_job_at = utcnow()


def _tracked(job: Callable[..., None], args: tuple) -> None:
    global _pending
    try:
        _run(job, args)
    finally:
        with _lock:
            _pending -= 1


def status() -> dict:
    """Round-trips a no-op through the pool, so a stuck worker reports as degraded."""
    started = time.perf_counter()
    try:
        _pool.submit(lambda: None).result(timeout=2)
        healthy, latency = True, round((time.perf_counter() - started) * 1000, 1)
    except FutureTimeout:
        healthy, latency = False, None
    with _lock:
        return {"healthy": healthy, "latency_ms": latency, "queued": _pending, "failed_jobs": _failures,
                "last_job_at": _last_job_at.isoformat() if _last_job_at else None}


def recover_interrupted_uploads() -> int:
    """Jobs live in memory, so any upload still marked active at startup was interrupted."""
    with session_scope() as db:
        interrupted = db.scalars(select(LogUpload).where(LogUpload.status.in_(("queued", "processing")))).all()
        for upload in interrupted:
            upload.status = "failed"
            upload.error_message = "Processing was interrupted by a server restart. Please upload the file again."
        return len(interrupted)


def run_maintenance() -> dict:
    """Apply retention to real data and purge expired credentials. Synthetic demo data is exempt."""
    now = utcnow()
    removed = 0
    with session_scope() as db:
        for workspace in db.scalars(select(Workspace)).all():
            cutoff = now - timedelta(days=workspace.retention_days)
            result = db.execute(delete(SecurityEvent).where(
                SecurityEvent.workspace_id == workspace.id, SecurityEvent.occurred_at < cutoff, SecurityEvent.is_demo.is_(False)
            ))
            removed += result.rowcount or 0
        db.execute(delete(UserSession).where(UserSession.expires_at < now - timedelta(days=7)))
        db.execute(delete(PasswordResetToken).where(PasswordResetToken.expires_at < now - timedelta(days=1)))
    return {"events_removed": removed}


def _maintenance_loop() -> None:
    from .seed import refresh_demo_timelines

    while not _stop.wait(6 * 3600):
        try:
            run_maintenance()
            refresh_demo_timelines()
        except Exception:  # noqa: BLE001
            logger.exception("Maintenance run failed")


def start_maintenance() -> None:
    _stop.clear()
    threading.Thread(target=_maintenance_loop, name="sc-maintenance", daemon=True).start()


def shutdown() -> None:
    _stop.set()
