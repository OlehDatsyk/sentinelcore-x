"""Workspace settings, team members, assets, audit log and demo data controls."""
from __future__ import annotations

import secrets
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from ..deps import DB, Admin, CurrentUser, Writer, audit
from ..models import Asset, AuditLog, User, UserSession, utcnow
from ..schemas import AssetIn, AssetOut, AuditOut, MemberCreate, MemberCreated, MemberUpdate, Page, UserOut, WorkspaceOut, WorkspaceUpdate
from ..security import hash_password
from ..services.seed import clear_demo_data, load_demo_data
from ..utils import like_pattern, owned_or_404, paginate

router = APIRouter(prefix="/workspace", tags=["workspace"])


@router.get("", response_model=WorkspaceOut)
def get_workspace(user: CurrentUser):
    return user.workspace


@router.patch("", response_model=WorkspaceOut)
def update_workspace(payload: WorkspaceUpdate, request: Request, user: Admin, db: DB):
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    for field, value in changes.items():
        setattr(user.workspace, field, value)
    audit(db, "workspace.updated", user=user, request=request, fields=sorted(changes))
    db.commit()
    return user.workspace


@router.get("/members", response_model=list[UserOut])
def list_members(user: CurrentUser, db: DB):
    return db.scalars(select(User).where(User.workspace_id == user.workspace_id).order_by(User.full_name)).unique().all()


@router.post("/members", response_model=MemberCreated, status_code=201)
def create_member(payload: MemberCreate, request: Request, user: Admin, db: DB):
    email = payload.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    temporary = secrets.token_urlsafe(14)
    member = User(workspace_id=user.workspace_id, email=email, full_name=payload.full_name.strip(), job_title=payload.job_title, role=payload.role, password_hash=hash_password(temporary))
    db.add(member)
    db.flush()
    audit(db, "member.created", user=user, request=request, target_type="user", target_id=member.id, role=payload.role)
    db.commit()
    db.refresh(member)
    return MemberCreated(user=UserOut.model_validate(member), temporary_password=temporary)


def _member(db, user: User, member_id: str) -> User:
    member = db.scalar(select(User).where(User.id == member_id, User.workspace_id == user.workspace_id))
    if member is None:
        raise HTTPException(status_code=404, detail="Member not found.")
    return member


@router.patch("/members/{member_id}", response_model=UserOut)
def update_member(member_id: str, payload: MemberUpdate, request: Request, user: Admin, db: DB):
    member = _member(db, user, member_id)
    if member.role == "owner":
        raise HTTPException(status_code=403, detail="The workspace owner cannot be changed here.")
    if member.id == user.id:
        raise HTTPException(status_code=400, detail="You cannot change your own role or access.")
    if payload.role is not None:
        member.role = payload.role
    if payload.is_active is not None:
        member.is_active = payload.is_active
        if not payload.is_active:
            db.execute(update(UserSession).where(UserSession.user_id == member.id, UserSession.revoked_at.is_(None)).values(revoked_at=utcnow()))
    audit(db, "member.updated", user=user, request=request, target_type="user", target_id=member.id, role=payload.role, is_active=payload.is_active)
    db.commit()
    return member


@router.post("/demo-data", response_model=WorkspaceOut)
def load_demo(request: Request, user: Admin, db: DB):
    workspace = user.workspace
    if workspace.demo_loaded:
        raise HTTPException(status_code=409, detail="Demonstration data is already loaded.")
    members = list(db.scalars(select(User).where(User.workspace_id == workspace.id, User.is_active.is_(True))).unique().all())
    members.sort(key=lambda m: m.id != user.id)
    load_demo_data(db, workspace, members[:3])
    audit(db, "workspace.demo_loaded", user=user, request=request)
    db.commit()
    return workspace


@router.delete("/demo-data", response_model=WorkspaceOut)
def remove_demo(request: Request, user: Admin, db: DB):
    clear_demo_data(db, user.workspace)
    audit(db, "workspace.demo_cleared", user=user, request=request)
    db.commit()
    return user.workspace


@router.get("/assets", response_model=Page[AssetOut])
def list_assets(user: CurrentUser, db: DB, q: str | None = Query(default=None, max_length=120), page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=200)] = 25):
    query = select(Asset).where(Asset.workspace_id == user.workspace_id)
    if q:
        pattern = like_pattern(q)
        query = query.where(Asset.name.ilike(pattern, escape="\\") | Asset.ip_address.ilike(pattern, escape="\\"))
    items, total = paginate(db, query.order_by(Asset.name), page, page_size)
    return Page(items=[AssetOut.model_validate(a) for a in items], total=total, page=page, page_size=page_size)


@router.post("/assets", response_model=AssetOut, status_code=201)
def create_asset(payload: AssetIn, request: Request, user: Writer, db: DB):
    asset = Asset(workspace_id=user.workspace_id, **payload.model_dump())
    db.add(asset)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An asset with this name already exists.") from exc
    audit(db, "asset.created", user=user, request=request, target_type="asset", target_id=asset.id)
    db.commit()
    return asset


@router.put("/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: str, payload: AssetIn, request: Request, user: Writer, db: DB):
    asset = owned_or_404(db, Asset, asset_id, user.workspace_id, "Asset")
    for field, value in payload.model_dump().items():
        setattr(asset, field, value)
    try:
        audit(db, "asset.updated", user=user, request=request, target_type="asset", target_id=asset.id)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An asset with this name already exists.") from exc
    return asset


@router.delete("/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: str, request: Request, user: Writer, db: DB) -> Response:
    asset = owned_or_404(db, Asset, asset_id, user.workspace_id, "Asset")
    db.delete(asset)
    audit(db, "asset.deleted", user=user, request=request, target_type="asset", target_id=asset_id)
    db.commit()
    return Response(status_code=204)


@router.get("/audit", response_model=Page[AuditOut])
def list_audit(user: Admin, db: DB, action: str | None = Query(default=None, max_length=60), page: Annotated[int, Query(ge=1)] = 1, page_size: Annotated[int, Query(ge=1, le=200)] = 25):
    query = select(AuditLog).where(AuditLog.workspace_id == user.workspace_id)
    if action:
        query = query.where(AuditLog.action.ilike(like_pattern(action), escape="\\"))
    items, total = paginate(db, query.order_by(AuditLog.created_at.desc()), page, page_size)
    return Page(items=[AuditOut.model_validate(a) for a in items], total=total, page=page, page_size=page_size)
