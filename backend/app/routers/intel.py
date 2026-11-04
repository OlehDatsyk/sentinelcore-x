"""Threat intelligence: indicator investigation, the indicator database and lookup history."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..config import get_settings
from ..deps import DB, CurrentUser, Writer, audit
from ..models import IndicatorLookup, ThreatIndicator
from ..schemas import IndicatorIn, IndicatorOut, LookupIn, LookupOut, Page
from ..security import enforce_rate_limit
from ..services.intel import SAMPLE_INTEL, IndicatorError, analyse_indicator, normalise, resolve_key
from ..utils import like_pattern, owned_or_404, paginate

router = APIRouter(prefix="/intel", tags=["threat-intelligence"])


@router.get("/status")
def intel_status(user: CurrentUser, db: DB) -> dict:
    settings = get_settings()
    vt, _ = resolve_key(db, user.workspace_id, "virustotal", settings.virustotal_api_key)
    abuse, _ = resolve_key(db, user.workspace_id, "abuseipdb", settings.abuseipdb_api_key)
    return {"virustotal": bool(vt), "abuseipdb": bool(abuse), "live": bool(vt or abuse),
            "sample_indicators": [{"indicator_type": kind, "value": value} for kind, value in SAMPLE_INTEL]}


@router.post("/lookup", response_model=LookupOut, status_code=201)
def lookup(payload: LookupIn, request: Request, user: Writer, db: DB):
    enforce_rate_limit(f"intel:{user.id}", 30, 60)
    try:
        result = analyse_indicator(db, user.workspace, user.id, payload.indicator_type, payload.value)
    except IndicatorError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    db.flush()
    audit(db, "intel.lookup", user=user, request=request, target_type="indicator", target_id=result.id, indicator_type=result.indicator_type, mode=result.mode)
    db.commit()
    return result


@router.get("/lookups", response_model=Page[LookupOut])
def history(user: CurrentUser, db: DB, q: Annotated[str | None, Query(max_length=200)] = None, page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=100)] = 15):
    query = select(IndicatorLookup).where(IndicatorLookup.workspace_id == user.workspace_id)
    if q:
        query = query.where(IndicatorLookup.value.ilike(like_pattern(q), escape="\\"))
    items, total = paginate(db, query.order_by(IndicatorLookup.created_at.desc()), page, page_size)
    return Page(items=[LookupOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


@router.get("/lookups/{lookup_id}", response_model=LookupOut)
def get_lookup(lookup_id: str, user: CurrentUser, db: DB):
    return owned_or_404(db, IndicatorLookup, lookup_id, user.workspace_id, "Lookup")


@router.get("/indicators", response_model=Page[IndicatorOut])
def list_indicators(user: CurrentUser, db: DB, q: Annotated[str | None, Query(max_length=200)] = None, indicator_type: Annotated[str | None, Query(max_length=10)] = None,
                    risk_level: Annotated[str | None, Query(max_length=10)] = None, page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=100)] = 15):
    query = select(ThreatIndicator).where(ThreatIndicator.workspace_id == user.workspace_id)
    if q:
        query = query.where(ThreatIndicator.value.ilike(like_pattern(q), escape="\\"))
    if indicator_type:
        query = query.where(ThreatIndicator.indicator_type == indicator_type)
    if risk_level:
        query = query.where(ThreatIndicator.risk_level == risk_level)
    items, total = paginate(db, query.order_by(ThreatIndicator.created_at.desc(), ThreatIndicator.id), page, page_size)
    return Page(items=[IndicatorOut.model_validate(i) for i in items], total=total, page=page, page_size=page_size)


@router.post("/indicators", response_model=IndicatorOut, status_code=201)
def create_indicator(payload: IndicatorIn, request: Request, user: Writer, db: DB):
    try:
        kind, value = normalise(payload.indicator_type, payload.value)
    except IndicatorError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    row = ThreatIndicator(workspace_id=user.workspace_id, indicator_type=kind, value=value, risk_level=payload.risk_level, source=payload.source.strip(), description=payload.description,
                          tags=[tag.strip()[:40] for tag in payload.tags if tag.strip()], created_by_id=user.id)
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="This indicator is already in the database.") from exc
    audit(db, "indicator.created", user=user, request=request, target_type="indicator", target_id=row.id)
    db.commit()
    return row


@router.delete("/indicators/{indicator_id}", status_code=204)
def delete_indicator(indicator_id: str, request: Request, user: Writer, db: DB) -> Response:
    row = owned_or_404(db, ThreatIndicator, indicator_id, user.workspace_id, "Indicator")
    db.delete(row)
    audit(db, "indicator.deleted", user=user, request=request, target_type="indicator", target_id=indicator_id)
    db.commit()
    return Response(status_code=204)
