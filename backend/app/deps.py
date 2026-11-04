"""Request dependencies: authentication, role checks and audit logging."""
from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import get_settings
from .database import get_db
from .models import AuditLog, User, UserSession, utcnow
from .security import client_ip, hash_token

DB = Annotated[Session, Depends(get_db)]


def get_current_session(request: Request, db: DB) -> UserSession:
    settings = get_settings()
    token = request.cookies.get(settings.session_cookie_name)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    session = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    now = utcnow()
    if session is None or session.revoked_at is not None or session.expires_at <= now:
        raise HTTPException(status_code=401, detail="Your session has expired. Please sign in again.")
    if session.last_seen_at + timedelta(minutes=settings.session_idle_minutes) <= now:
        session.revoked_at = now
        db.commit()
        raise HTTPException(status_code=401, detail="Your session has expired. Please sign in again.")
    if (now - session.last_seen_at).total_seconds() > 60:
        session.last_seen_at = now
        db.commit()
    return session


CurrentSession = Annotated[UserSession, Depends(get_current_session)]


def get_current_user(session: CurrentSession, db: DB) -> User:
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_writer(user: CurrentUser) -> User:
    if user.role == "viewer":
        raise HTTPException(status_code=403, detail="Your role has read-only access.")
    return user


def require_admin(user: CurrentUser) -> User:
    if user.role not in {"owner", "admin"}:
        raise HTTPException(status_code=403, detail="Administrator access is required.")
    return user


Writer = Annotated[User, Depends(require_writer)]
Admin = Annotated[User, Depends(require_admin)]


def audit(
    db: Session,
    action: str,
    *,
    user: User | None = None,
    workspace_id: str | None = None,
    actor_email: str | None = None,
    request: Request | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    **details,
) -> None:
    """Add an audit row to the current transaction. Secrets must never be passed in details."""
    db.add(
        AuditLog(
            workspace_id=workspace_id or (user.workspace_id if user else None),
            user_id=user.id if user else None,
            actor_email=actor_email or (user.email if user else None),
            action=action,
            target_type=target_type,
            target_id=target_id,
            ip_address=client_ip(request) if request else None,
            details=details,
        )
    )
