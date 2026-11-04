"""Report generation and PDF/CSV export."""
from __future__ import annotations

import re
from typing import Annotated

from fastapi import APIRouter, Query, Request, Response
from sqlalchemy import select

from ..deps import DB, CurrentUser, Writer, audit
from ..models import Report
from ..schemas import Page, ReportDetail, ReportIn, ReportSummary
from ..security import enforce_rate_limit
from ..services.reports import build_report, render_csv, render_pdf
from ..utils import like_pattern, owned_or_404, paginate

router = APIRouter(prefix="/reports", tags=["reports"])


def _download_name(report: Report, extension: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", report.title.lower()).strip("-")[:60] or "report"
    return f"sentinelcore-{slug}-{report.created_at:%Y%m%d}.{extension}"


@router.post("", response_model=ReportDetail, status_code=201)
def create_report(payload: ReportIn, request: Request, user: Writer, db: DB):
    enforce_rate_limit(f"report:{user.id}", 30, 60)
    title, content, contains_demo = build_report(db, user.workspace, payload.report_type, payload.title, payload.days, payload.incident_id, payload.upload_id)
    report = Report(workspace_id=user.workspace_id, created_by_id=user.id, report_type=payload.report_type, title=title, content=content, contains_demo=contains_demo,
                    parameters={"days": payload.days, "incident_id": payload.incident_id, "upload_id": payload.upload_id})
    db.add(report)
    db.flush()
    audit(db, "report.generated", user=user, request=request, target_type="report", target_id=report.id, report_type=payload.report_type)
    db.commit()
    db.refresh(report)
    return report


@router.get("", response_model=Page[ReportSummary])
def list_reports(user: CurrentUser, db: DB, q: Annotated[str | None, Query(max_length=200)] = None, report_type: Annotated[str | None, Query(max_length=30)] = None,
                 page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=100)] = 15):
    query = select(Report).where(Report.workspace_id == user.workspace_id)
    if q:
        query = query.where(Report.title.ilike(like_pattern(q), escape="\\"))
    if report_type:
        query = query.where(Report.report_type == report_type)
    items, total = paginate(db, query.order_by(Report.created_at.desc()), page, page_size)
    return Page(items=[ReportSummary.model_validate(r) for r in items], total=total, page=page, page_size=page_size)


@router.get("/{report_id}", response_model=ReportDetail)
def get_report(report_id: str, user: CurrentUser, db: DB):
    return owned_or_404(db, Report, report_id, user.workspace_id, "Report")


@router.get("/{report_id}/pdf")
def report_pdf(report_id: str, request: Request, user: CurrentUser, db: DB) -> Response:
    report = owned_or_404(db, Report, report_id, user.workspace_id, "Report")
    audit(db, "report.exported", user=user, request=request, target_type="report", target_id=report.id, format="pdf")
    db.commit()
    return Response(render_pdf(report.content, report.contains_demo), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{_download_name(report, "pdf")}"'})


@router.get("/{report_id}/csv")
def report_csv(report_id: str, request: Request, user: CurrentUser, db: DB) -> Response:
    report = owned_or_404(db, Report, report_id, user.workspace_id, "Report")
    audit(db, "report.exported", user=user, request=request, target_type="report", target_id=report.id, format="csv")
    db.commit()
    return Response(render_csv(report.content), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{_download_name(report, "csv")}"'})


@router.delete("/{report_id}", status_code=204)
def delete_report(report_id: str, request: Request, user: Writer, db: DB) -> Response:
    report = owned_or_404(db, Report, report_id, user.workspace_id, "Report")
    db.delete(report)
    audit(db, "report.deleted", user=user, request=request, target_type="report", target_id=report_id)
    db.commit()
    return Response(status_code=204)
