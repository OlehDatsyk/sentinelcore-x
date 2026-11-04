"""Log upload, analysis results, AI review and export."""
from __future__ import annotations

import hashlib
import os
import re
import uuid
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, Query, Request, Response, UploadFile
from sqlalchemy import select

from ..config import get_settings
from ..deps import DB, CurrentUser, Writer, audit
from ..models import AIAnalysisResult, LogUpload
from ..schemas import AIAnalysisOut, AnalysisOut, Page, UploadDetail, UploadOut
from ..security import enforce_rate_limit
from ..services import worker
from ..services.ai.base import AIError
from ..services.ai.service import analyse_upload
from ..services.log_pipeline import process_upload
from ..services.logparser import ALLOWED_EXTENSIONS, LogValidationError, validate_and_decode
from ..utils import like_pattern, owned_or_404, paginate, to_csv

router = APIRouter(prefix="/logs", tags=["logs"])
_CHUNK = 1024 * 1024


def safe_filename(name: str | None) -> str:
    """Keep a display-only name. Disk paths use a generated UUID, so traversal has nothing to act on."""
    base = re.split(r"[\\/]", name or "")[-1]
    base = re.sub(r"[^\w.\- ()]", "_", base).strip(" .")
    return base[:200] or "upload.log"


@router.post("/uploads", response_model=UploadOut, status_code=202)
async def upload_log(request: Request, user: Writer, db: DB, file: Annotated[UploadFile, File()]):
    settings = get_settings()
    enforce_rate_limit(f"upload:{user.id}", 30, 3600)
    filename = safe_filename(file.filename)
    extension = os.path.splitext(filename)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        audit(db, "log.upload_rejected", user=user, request=request, reason="extension", filename=filename)
        db.commit()
        raise HTTPException(status_code=415, detail=f"Unsupported file type. Allowed types: {', '.join(sorted(ALLOWED_EXTENSIONS))}.")
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    path = settings.upload_dir / f"{uuid.uuid4()}.upload"
    digest = hashlib.sha256()
    size = 0
    head = b""
    try:
        with path.open("xb") as out:
            while chunk := await file.read(_CHUNK):
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise HTTPException(status_code=413, detail=f"The file is larger than the {settings.max_upload_mb} MB limit.")
                if len(head) < 65536:
                    head += chunk[:65536 - len(head)]
                digest.update(chunk)
                out.write(chunk)
        validate_and_decode(head, extension)
    except LogValidationError as exc:
        path.unlink(missing_ok=True)
        audit(db, "log.upload_rejected", user=user, request=request, reason="content", filename=filename)
        db.commit()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except HTTPException:
        path.unlink(missing_ok=True)
        audit(db, "log.upload_rejected", user=user, request=request, reason="size", filename=filename)
        db.commit()
        raise
    upload = LogUpload(workspace_id=user.workspace_id, uploaded_by_id=user.id, filename=filename, size_bytes=size, sha256=digest.hexdigest())
    db.add(upload)
    db.flush()
    audit(db, "log.uploaded", user=user, request=request, target_type="log_upload", target_id=upload.id, filename=filename, size=size)
    db.commit()
    worker.submit(process_upload, upload.id, str(path), extension)
    db.refresh(upload)
    return upload


@router.get("/uploads", response_model=Page[UploadOut])
def list_uploads(user: CurrentUser, db: DB, q: Annotated[str | None, Query(max_length=200)] = None, status: Annotated[str | None, Query(max_length=20)] = None,
                 page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=100)] = 25):
    query = select(LogUpload).where(LogUpload.workspace_id == user.workspace_id)
    if q:
        query = query.where(LogUpload.filename.ilike(like_pattern(q), escape="\\"))
    if status:
        query = query.where(LogUpload.status == status)
    items, total = paginate(db, query.order_by(LogUpload.created_at.desc()), page, page_size)
    return Page(items=[UploadOut.model_validate(u) for u in items], total=total, page=page, page_size=page_size)


def _latest_ai(db, upload: LogUpload) -> AIAnalysisResult | None:
    return db.scalar(select(AIAnalysisResult).where(AIAnalysisResult.workspace_id == upload.workspace_id, AIAnalysisResult.subject_type == "upload", AIAnalysisResult.subject_id == upload.id)
                     .order_by(AIAnalysisResult.created_at.desc()))


@router.get("/uploads/{upload_id}", response_model=UploadDetail)
def get_upload(upload_id: str, user: CurrentUser, db: DB) -> UploadDetail:
    upload = owned_or_404(db, LogUpload, upload_id, user.workspace_id, "Log upload")
    analysis = _latest_ai(db, upload)
    return UploadDetail(**UploadOut.model_validate(upload).model_dump(), result=AnalysisOut.model_validate(upload.result) if upload.result else None,
                        ai_analysis=AIAnalysisOut.model_validate(analysis) if analysis else None)


@router.post("/uploads/{upload_id}/analyze", response_model=AIAnalysisOut, status_code=201)
def analyze_upload(upload_id: str, request: Request, user: Writer, db: DB):
    enforce_rate_limit(f"ai:{user.id}", 20, 60)
    upload = owned_or_404(db, LogUpload, upload_id, user.workspace_id, "Log upload")
    if upload.result is None:
        raise HTTPException(status_code=409, detail="This upload has no completed analysis yet.")
    try:
        outcome = analyse_upload(db, user.workspace, upload)
    except AIError as exc:
        audit(db, "ai.failed", user=user, request=request, target_type="log_upload", target_id=upload.id, kind=exc.kind)
        db.commit()
        raise HTTPException(status_code=exc.status_code, detail=exc.user_message) from exc
    row = AIAnalysisResult(workspace_id=user.workspace_id, subject_type="upload", subject_id=upload.id, mode=outcome.mode, provider=outcome.provider, model=outcome.model, content=outcome.data,
                           input_tokens=outcome.input_tokens, output_tokens=outcome.output_tokens, duration_ms=outcome.duration_ms, created_by_id=user.id)
    db.add(row)
    audit(db, "ai.log_analyzed", user=user, request=request, target_type="log_upload", target_id=upload.id, mode=outcome.mode, provider=outcome.provider,
          input_tokens=outcome.input_tokens, output_tokens=outcome.output_tokens)
    db.commit()
    return row


@router.get("/uploads/{upload_id}/export")
def export_upload(upload_id: str, user: CurrentUser, db: DB, format: str = "csv") -> Response:  # noqa: A002
    upload = owned_or_404(db, LogUpload, upload_id, user.workspace_id, "Log upload")
    if upload.result is None:
        raise HTTPException(status_code=409, detail="This upload has no completed analysis yet.")
    stem = re.sub(r"[^\w.-]", "_", os.path.splitext(upload.filename)[0])[:80]
    if format == "json":
        detail = get_upload(upload_id, user, db)
        return Response(detail.model_dump_json(indent=2), media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{stem}-analysis.json"'})
    if format != "csv":
        raise HTTPException(status_code=422, detail="Format must be csv or json.")
    result = upload.result
    rows = [[f["severity"], f["classification"], f["category"], f["title"], f["description"], f["count"], f.get("source_ip"), f.get("first_seen"), f.get("last_seen"), f["recommendation"]] for f in result.findings]
    body = to_csv(["severity", "classification", "category", "title", "description", "records", "source_ip", "first_seen", "last_seen", "recommendation"], rows)
    return Response(body, media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{stem}-findings.csv"'})


@router.delete("/uploads/{upload_id}", status_code=204)
def delete_upload(upload_id: str, request: Request, user: Writer, db: DB) -> Response:
    upload = owned_or_404(db, LogUpload, upload_id, user.workspace_id, "Log upload")
    if upload.status in {"queued", "processing"}:
        raise HTTPException(status_code=409, detail="This upload is still being processed.")
    for analysis in db.scalars(select(AIAnalysisResult).where(AIAnalysisResult.workspace_id == user.workspace_id, AIAnalysisResult.subject_id == upload.id)).all():
        db.delete(analysis)
    db.delete(upload)
    audit(db, "log.deleted", user=user, request=request, target_type="log_upload", target_id=upload_id)
    db.commit()
    return Response(status_code=204)
