"""Registration, login, sessions and password reset."""
from __future__ import annotations

import logging
import smtplib
import ssl
from datetime import timedelta
from email.message import EmailMessage

from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy import select, update

from ..config import get_settings
from ..deps import DB, CurrentSession, CurrentUser, audit
from ..models import PasswordResetToken, User, UserSession, Workspace, utcnow
from ..schemas import ChangePasswordIn, ForgotPasswordIn, LoginIn, MeOut, ProfileUpdate, RegisterIn, ResetPasswordIn, SessionOut, UserOut, WorkspaceOut
from ..security import client_ip, enforce_rate_limit, hash_password, hash_token, new_token, verify_password
from ..services.seed import load_demo_data

router = APIRouter(prefix="/auth", tags=["auth"])
logger = logging.getLogger("sentinelcore.auth")
_GENERIC_LOGIN_ERROR = "Incorrect email or password."


def _start_session(db, request: Request, response: Response, user: User) -> None:
    settings = get_settings()
    token = new_token()
    now = utcnow()
    db.add(UserSession(user_id=user.id, token_hash=hash_token(token), created_at=now, last_seen_at=now,
                       expires_at=now + timedelta(hours=settings.session_absolute_hours), ip_address=client_ip(request),
                       user_agent=(request.headers.get("user-agent") or "")[:255] or None))
    response.set_cookie(settings.session_cookie_name, token, httponly=True, samesite="lax", secure=settings.cookie_secure,
                        max_age=settings.session_absolute_hours * 3600, path="/")


def _me(user: User) -> MeOut:
    return MeOut(user=UserOut.model_validate(user), workspace=WorkspaceOut.model_validate(user.workspace))


@router.get("/config")
def auth_config() -> dict:
    """Public flags the sign-in page needs. Contains no secrets."""
    settings = get_settings()
    return {"registration_enabled": settings.registration_enabled, "demo_login_enabled": settings.demo_login_allowed and settings.seed_demo_account,
            "password_reset_exposes_token": settings.expose_reset_token, "email_configured": bool(settings.smtp_host)}


@router.post("/register", response_model=MeOut, status_code=201)
def register(payload: RegisterIn, request: Request, response: Response, db: DB) -> MeOut:
    settings = get_settings()
    enforce_rate_limit(f"register:{client_ip(request)}", 10, 3600)
    if not settings.registration_enabled:
        raise HTTPException(status_code=403, detail="Registration is disabled on this deployment.")
    email = payload.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    workspace = Workspace(name=payload.workspace_name.strip())
    db.add(workspace)
    db.flush()
    user = User(workspace_id=workspace.id, email=email, full_name=payload.full_name.strip(), password_hash=hash_password(payload.password), role="owner", last_login_at=utcnow())
    db.add(user)
    db.flush()
    if payload.load_demo_data:
        load_demo_data(db, workspace, [user])
    audit(db, "auth.register", user=user, request=request, demo_data=payload.load_demo_data)
    _start_session(db, request, response, user)
    db.commit()
    db.refresh(user)
    return _me(user)


@router.post("/login", response_model=MeOut)
def login(payload: LoginIn, request: Request, response: Response, db: DB) -> MeOut:
    settings = get_settings()
    ip = client_ip(request)
    email = payload.email.lower()
    enforce_rate_limit(f"login-ip:{ip}", 20, 60)
    enforce_rate_limit(f"login-email:{email}", 10, 300)
    user = db.scalar(select(User).where(User.email == email))
    now = utcnow()
    if user is not None and user.locked_until and user.locked_until > now:
        verify_password(None, payload.password)  # keep timing uniform
        audit(db, "auth.login_blocked", user=user, request=request)
        db.commit()
        raise HTTPException(status_code=401, detail=_GENERIC_LOGIN_ERROR)
    valid = verify_password(user.password_hash if user else None, payload.password)
    if user is None or not valid or not user.is_active:
        if user is not None:
            user.failed_logins += 1
            if user.failed_logins >= settings.login_max_failures:
                user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
                user.failed_logins = 0
            audit(db, "auth.login_failed", user=user, request=request)
        else:
            audit(db, "auth.login_failed", actor_email=email[:254], request=request)
        db.commit()
        raise HTTPException(status_code=401, detail=_GENERIC_LOGIN_ERROR)
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    audit(db, "auth.login", user=user, request=request)
    _start_session(db, request, response, user)
    db.commit()
    db.refresh(user)
    return _me(user)


@router.post("/demo-login", response_model=MeOut)
def demo_login(request: Request, response: Response, db: DB) -> MeOut:
    """Sign in to the synthetic demo workspace. It is off by default in production."""
    settings = get_settings()
    enforce_rate_limit(f"demo-login:{client_ip(request)}", 30, 60)
    if not (settings.demo_login_allowed and settings.seed_demo_account):
        raise HTTPException(status_code=403, detail="Demo access is not available on this deployment.")
    user = db.scalar(select(User).where(User.email == settings.demo_user_email))
    if user is None:
        raise HTTPException(status_code=503, detail="The demo workspace has not been created.")
    user.last_login_at = utcnow()
    audit(db, "auth.demo_login", user=user, request=request)
    _start_session(db, request, response, user)
    db.commit()
    db.refresh(user)
    return _me(user)


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, session: CurrentSession, db: DB) -> Response:
    session.revoked_at = utcnow()
    user = db.get(User, session.user_id)
    audit(db, "auth.logout", user=user, request=request)
    db.commit()
    response = Response(status_code=204)
    settings = get_settings()
    response.delete_cookie(settings.session_cookie_name, path="/", samesite="lax", secure=settings.cookie_secure, httponly=True)
    return response


@router.get("/me", response_model=MeOut)
def me(user: CurrentUser) -> MeOut:
    return _me(user)


@router.patch("/me", response_model=UserOut)
def update_profile(payload: ProfileUpdate, request: Request, user: CurrentUser, db: DB) -> User:
    for field, value in payload.model_dump(exclude_unset=True).items():
        if field == "full_name" and value is None:
            continue
        setattr(user, field, value)
    audit(db, "user.profile_updated", user=user, request=request, target_type="user", target_id=user.id)
    db.commit()
    return user


@router.post("/change-password", status_code=204)
def change_password(payload: ChangePasswordIn, request: Request, user: CurrentUser, session: CurrentSession, db: DB) -> Response:
    enforce_rate_limit(f"change-password:{user.id}", 10, 900)
    if not verify_password(user.password_hash, payload.current_password):
        audit(db, "user.password_change_failed", user=user, request=request)
        db.commit()
        raise HTTPException(status_code=400, detail="Your current password is incorrect.")
    user.password_hash = hash_password(payload.new_password)
    db.execute(update(UserSession).where(UserSession.user_id == user.id, UserSession.id != session.id, UserSession.revoked_at.is_(None)).values(revoked_at=utcnow()))
    audit(db, "user.password_changed", user=user, request=request)
    db.commit()
    return Response(status_code=204)


def _send_reset_email(to: str, token: str) -> None:
    settings = get_settings()
    message = EmailMessage()
    message["Subject"] = "Reset your SentinelCore AI password"
    message["From"] = settings.smtp_from or settings.smtp_username
    message["To"] = to
    message.set_content(f"Use this code on the reset page within {settings.password_reset_minutes} minutes:\n\n{token}\n\nIf you did not ask for this, you can ignore this email.")
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            smtp.starttls(context=ssl.create_default_context())  # verifies the certificate and host name
            if settings.smtp_username:
                smtp.login(settings.smtp_username, settings.smtp_password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        logger.warning("Password reset email could not be sent.")


@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordIn, request: Request, db: DB) -> dict:
    """Responds the same way whether or not the account exists, so emails cannot be enumerated."""
    settings = get_settings()
    enforce_rate_limit(f"forgot-ip:{client_ip(request)}", 10, 3600)
    enforce_rate_limit(f"forgot-email:{payload.email.lower()}", 3, 3600)
    body: dict = {"message": "If that account exists, reset instructions have been issued."}
    user = db.scalar(select(User).where(User.email == payload.email.lower(), User.is_active.is_(True)))
    if user is not None:
        token = new_token()
        db.add(PasswordResetToken(user_id=user.id, token_hash=hash_token(token), expires_at=utcnow() + timedelta(minutes=settings.password_reset_minutes)))
        audit(db, "auth.password_reset_requested", user=user, request=request)
        db.commit()
        if settings.smtp_host:
            _send_reset_email(user.email, token)
        if settings.expose_reset_token:
            body["dev_reset_token"] = token
    return body


@router.post("/reset-password", status_code=204)
def reset_password(payload: ResetPasswordIn, request: Request, db: DB) -> Response:
    enforce_rate_limit(f"reset:{client_ip(request)}", 10, 900)
    row = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(payload.token)))
    if row is None or row.used_at is not None or row.expires_at <= utcnow():
        raise HTTPException(status_code=400, detail="This reset code is invalid or has expired.")
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=400, detail="This reset code is invalid or has expired.")
    user.password_hash = hash_password(payload.password)
    user.failed_logins = 0
    user.locked_until = None
    row.used_at = utcnow()
    db.execute(update(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None)).values(revoked_at=utcnow()))
    audit(db, "auth.password_reset", user=user, request=request)
    db.commit()
    return Response(status_code=204)


@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(user: CurrentUser, session: CurrentSession, db: DB) -> list[SessionOut]:
    rows = db.scalars(select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None), UserSession.expires_at > utcnow())
                      .order_by(UserSession.last_seen_at.desc())).all()
    result = []
    for row in rows:
        item = SessionOut.model_validate(row)
        item.current = row.id == session.id
        result.append(item)
    return result


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(session_id: str, request: Request, user: CurrentUser, db: DB) -> Response:
    row = db.scalar(select(UserSession).where(UserSession.id == session_id, UserSession.user_id == user.id))
    if row is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    row.revoked_at = utcnow()
    audit(db, "auth.session_revoked", user=user, request=request, target_type="session", target_id=session_id)
    db.commit()
    return Response(status_code=204)
