from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.config import Settings
from app.database import SessionLocal
from app.models import AuditLog, User, UserSession, utcnow
from conftest import API, PASSWORD, make_client, register


def test_register_login_logout_flow(client):
    me = register(client)
    assert me["user"]["role"] == "owner"
    assert me["workspace"]["name"] == "Acme Security"
    assert client.get(f"{API}/auth/me").status_code == 200
    assert client.post(f"{API}/auth/logout").status_code == 204
    assert client.get(f"{API}/auth/me").status_code == 401
    assert client.post(f"{API}/auth/login", json={"email": "OWNER@example.com", "password": PASSWORD}).status_code == 200
    assert client.get(f"{API}/auth/me").status_code == 200


def test_session_cookie_is_httponly_and_token_is_hashed(client):
    response = client.post(f"{API}/auth/register", json={"email": "a@example.com", "full_name": "A", "workspace_name": "WS", "password": PASSWORD, "load_demo_data": False})
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    token = client.cookies.get("sc_session")
    with SessionLocal() as db:
        stored = db.scalar(select(UserSession))
    assert stored.token_hash != token and len(stored.token_hash) == 64


def test_password_is_hashed_with_argon2_and_never_returned(client):
    me = register(client)
    assert "password" not in str(me).lower()
    with SessionLocal() as db:
        assert db.scalar(select(User)).password_hash.startswith("$argon2")


def test_weak_password_rejected_without_echoing_it(client):
    response = client.post(f"{API}/auth/register", json={"email": "a@example.com", "full_name": "A", "workspace_name": "WS", "password": "short1", "load_demo_data": False})
    assert response.status_code == 422
    assert "short1" not in response.text
    assert "12 characters" in response.text


def test_duplicate_email_rejected(client):
    register(client)
    other = make_client()
    response = other.post(f"{API}/auth/register", json={"email": "owner@example.com", "full_name": "B", "workspace_name": "WS2", "password": PASSWORD, "load_demo_data": False})
    assert response.status_code == 409


def test_wrong_password_and_unknown_email_look_identical(client):
    register(client)
    wrong = client.post(f"{API}/auth/login", json={"email": "owner@example.com", "password": "not-the-password-1"})
    unknown = client.post(f"{API}/auth/login", json={"email": "nobody@example.com", "password": "not-the-password-1"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_account_locks_after_repeated_failures(client):
    register(client)
    client.post(f"{API}/auth/logout")
    for _ in range(5):
        client.post(f"{API}/auth/login", json={"email": "owner@example.com", "password": "wrong-password-123"})
    locked = client.post(f"{API}/auth/login", json={"email": "owner@example.com", "password": PASSWORD})
    assert locked.status_code == 401
    with SessionLocal() as db:
        assert db.scalar(select(User)).locked_until is not None
        actions = db.scalars(select(AuditLog.action)).all()
    assert "auth.login_failed" in actions and "auth.login_blocked" in actions


def test_protected_routes_require_authentication(client):
    for path in ("/auth/me", "/events", "/dashboard/summary", "/incidents", "/logs/uploads", "/reports", "/integrations", "/ai/conversations", "/intel/indicators", "/system/health", "/workspace/members"):
        assert client.get(API + path).status_code == 401, path


def test_expired_session_rejected(owner):
    with SessionLocal() as db:
        session = db.scalar(select(UserSession))
        session.expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
    assert owner.get(f"{API}/auth/me").status_code == 401


def test_idle_session_rejected(owner):
    with SessionLocal() as db:
        session = db.scalar(select(UserSession))
        session.last_seen_at = utcnow() - timedelta(days=1)
        db.commit()
    assert owner.get(f"{API}/auth/me").status_code == 401


def test_password_reset_flow_revokes_sessions_and_is_single_use(owner):
    response = owner.post(f"{API}/auth/forgot-password", json={"email": "owner@example.com"})
    token = response.json()["dev_reset_token"]
    new_password = "A-Brand-New-Passphrase-7"
    assert owner.post(f"{API}/auth/reset-password", json={"token": token, "password": new_password}).status_code == 204
    assert owner.get(f"{API}/auth/me").status_code == 401
    assert owner.post(f"{API}/auth/reset-password", json={"token": token, "password": "Another-Passphrase-99"}).status_code == 400
    assert owner.post(f"{API}/auth/login", json={"email": "owner@example.com", "password": new_password}).status_code == 200


def test_forgot_password_does_not_reveal_unknown_accounts(client):
    response = client.post(f"{API}/auth/forgot-password", json={"email": "ghost@example.com"})
    assert response.status_code == 200
    assert "dev_reset_token" not in response.json()


def test_change_password_requires_current_password(owner):
    assert owner.post(f"{API}/auth/change-password", json={"current_password": "wrong-one-123", "new_password": "A-Brand-New-Passphrase-7"}).status_code == 400
    assert owner.post(f"{API}/auth/change-password", json={"current_password": PASSWORD, "new_password": "A-Brand-New-Passphrase-7"}).status_code == 204


def test_session_can_be_listed_and_revoked(owner):
    sessions = owner.get(f"{API}/auth/sessions").json()
    assert len(sessions) == 1 and sessions[0]["current"] is True
    assert owner.delete(f"{API}/auth/sessions/{sessions[0]['id']}").status_code == 204
    assert owner.get(f"{API}/auth/me").status_code == 401


def test_csrf_header_required_for_mutations():
    from fastapi.testclient import TestClient

    from app.main import app

    bare = TestClient(app)
    response = bare.post(f"{API}/auth/login", json={"email": "a@example.com", "password": "whatever-1234"})
    assert response.status_code == 403


def test_security_headers_present(client):
    headers = client.get(f"{API}/auth/config").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"


def test_cors_refuses_unknown_origin(client):
    response = client.options(f"{API}/auth/login", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-sentinelcore-client"})
    assert "access-control-allow-origin" not in response.headers


def test_rate_limiter_blocks_and_recovers():
    from app.security import RateLimiter

    limiter = RateLimiter()
    assert limiter.check("k", 2, 60) is None
    assert limiter.check("k", 2, 60) is None
    assert limiter.check("k", 2, 60) is not None
    assert limiter.check("other", 2, 60) is None


def test_rate_limit_returns_429_with_retry_after(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "rate_limit_enabled", True)
    payload = {"email": "a@example.com", "password": "wrong-password-123"}
    codes = [client.post(f"{API}/auth/login", json=payload) for _ in range(12)]
    limited = [r for r in codes if r.status_code == 429]
    assert limited and limited[0].headers.get("retry-after")


def test_production_refuses_insecure_configuration():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(environment="production", secret_key="short")
    with pytest.raises(ValidationError):
        Settings(environment="production", secret_key="x" * 40, expose_reset_token=True)
    secure = Settings(environment="production", secret_key="x" * 40, expose_reset_token=False)
    assert secure.cookie_secure is True and secure.demo_login_allowed is False


def test_viewer_role_cannot_modify(owner):
    created = owner.post(f"{API}/workspace/members", json={"email": "view@example.com", "full_name": "Vic Viewer", "role": "viewer"}).json()
    viewer = make_client()
    assert viewer.post(f"{API}/auth/login", json={"email": "view@example.com", "password": created["temporary_password"]}).status_code == 200
    assert viewer.get(f"{API}/incidents").status_code == 200
    assert viewer.post(f"{API}/incidents", json={"title": "Not allowed"}).status_code == 403
    assert viewer.get(f"{API}/workspace/audit").status_code == 403
    assert viewer.put(f"{API}/integrations/virustotal", json={"api_key": "abcdefgh1234"}).status_code == 403


def test_deactivated_member_loses_access(owner):
    created = owner.post(f"{API}/workspace/members", json={"email": "ana@example.com", "full_name": "Ana", "role": "analyst"}).json()
    member = make_client()
    member.post(f"{API}/auth/login", json={"email": "ana@example.com", "password": created["temporary_password"]})
    assert member.get(f"{API}/auth/me").status_code == 200
    assert owner.patch(f"{API}/workspace/members/{created['user']['id']}", json={"is_active": False}).status_code == 200
    assert member.get(f"{API}/auth/me").status_code == 401


def test_unknown_api_route_returns_json_404(owner):
    response = owner.get(f"{API}/does-not-exist")
    assert response.status_code == 404 and response.json()["detail"] == "Not found."


def test_client_ip_uses_only_the_entry_added_by_the_trusted_proxy(monkeypatch):
    from types import SimpleNamespace

    from app.config import get_settings
    from app.security import client_ip

    request = SimpleNamespace(headers={"x-forwarded-for": "1.2.3.4, 203.0.113.9"}, client=SimpleNamespace(host="10.0.0.1"))
    monkeypatch.setattr(get_settings(), "trust_proxy_headers", True)
    assert client_ip(request) == "203.0.113.9"
    monkeypatch.setattr(get_settings(), "trust_proxy_headers", False)
    assert client_ip(request) == "10.0.0.1"


def test_reset_email_verifies_the_mail_server_certificate(monkeypatch):
    import ssl

    from app.config import get_settings
    from app.routers import auth as auth_router

    contexts = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self, context=None):
            contexts.append(context)

        def login(self, *args):
            pass

        def send_message(self, message):
            pass

    monkeypatch.setattr(auth_router.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(get_settings(), "smtp_host", "mail.example.test")
    monkeypatch.setattr(get_settings(), "smtp_from", "noreply@example.test")
    auth_router._send_reset_email("a@example.test", "code")
    assert contexts and contexts[0].verify_mode == ssl.CERT_REQUIRED and contexts[0].check_hostname
