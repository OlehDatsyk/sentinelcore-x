"""Provider configuration. Keys are write-only: the API reports only their presence and a hint."""
from __future__ import annotations

import httpx
from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy import select

from ..config import get_settings
from ..deps import DB, Admin, CurrentUser, audit
from ..models import Integration, utcnow
from ..schemas import IntegrationUpdate
from ..security import encrypt_secret, enforce_rate_limit, hash_token, new_token
from ..services.ai.base import AIError
from ..services.ai.service import _env_key, _env_model, build_provider
from ..services.intel import ABUSEIPDB_BASE, VT_BASE, resolve_key

router = APIRouter(prefix="/integrations", tags=["integrations"])
CATALOG = {
    "anthropic": {"name": "Anthropic Claude", "kind": "ai", "description": "Primary AI provider for the Security Analyst and log analysis."},
    "openai": {"name": "OpenAI", "kind": "ai", "description": "Alternative AI provider using structured JSON outputs."},
    "gemini": {"name": "Google Gemini", "kind": "ai", "description": "Alternative AI provider using structured JSON outputs."},
    "virustotal": {"name": "VirusTotal", "kind": "intel", "description": "Reputation for IP addresses, domains, URLs and file hashes."},
    "abuseipdb": {"name": "AbuseIPDB", "kind": "intel", "description": "Community abuse reports and a confidence score for IP addresses."},
}


def _row(db, workspace_id: str, provider: str) -> Integration | None:
    return db.scalar(select(Integration).where(Integration.workspace_id == workspace_id, Integration.provider == provider))


def _env_value(provider: str) -> str:
    settings = get_settings()
    if provider == "virustotal":
        return settings.virustotal_api_key
    if provider == "abuseipdb":
        return settings.abuseipdb_api_key
    return _env_key(provider)


def _view(db, workspace_id: str, provider: str) -> dict:
    row = _row(db, workspace_id, provider)
    meta = CATALOG[provider]
    env = bool(_env_value(provider))
    has_workspace_key = bool(row and row.encrypted_key)
    enabled = row.enabled if row else True
    return {
        "provider": provider, **meta, "enabled": enabled, "configured": enabled and (has_workspace_key or env),
        "key_source": "workspace" if has_workspace_key else "environment" if env else None, "key_hint": row.key_hint if row else None,
        "model": (row.model if row and row.model else _env_model(provider)) if meta["kind"] == "ai" else None,
        "last_tested_at": row.last_tested_at.isoformat() if row and row.last_tested_at else None, "last_test_ok": row.last_test_ok if row else None,
        "last_test_message": row.last_test_message if row else None,
    }


@router.get("")
def list_integrations(user: CurrentUser, db: DB) -> dict:
    ingest = _row(db, user.workspace_id, "ingest")
    return {
        "providers": [_view(db, user.workspace_id, provider) for provider in CATALOG],
        "ingest": {"enabled": bool(ingest and ingest.enabled and ingest.encrypted_key), "key_hint": ingest.key_hint if ingest else None, "endpoint": "/api/v1/ingest/events"},
    }


def _provider_or_404(provider: str) -> None:
    if provider not in CATALOG:
        raise HTTPException(status_code=404, detail="Unknown integration.")


@router.put("/{provider}")
def update_integration(provider: str, payload: IntegrationUpdate, request: Request, user: Admin, db: DB) -> dict:
    _provider_or_404(provider)
    row = _row(db, user.workspace_id, provider)
    if row is None:
        row = Integration(workspace_id=user.workspace_id, provider=provider)
        db.add(row)
    if payload.clear_key:
        row.encrypted_key, row.key_hint, row.last_test_ok, row.last_test_message, row.last_tested_at = None, None, None, None, None
    if payload.api_key:
        key = payload.api_key.strip()
        row.encrypted_key = encrypt_secret(key)
        row.key_hint = "..." + key[-4:]
        row.last_test_ok, row.last_test_message, row.last_tested_at = None, None, None
    if payload.enabled is not None:
        row.enabled = payload.enabled
    if payload.model is not None and CATALOG[provider]["kind"] == "ai":
        row.model = payload.model.strip() or None
    audit(db, "integration.updated", user=user, request=request, target_type="integration", target_id=provider, key_changed=bool(payload.api_key or payload.clear_key), enabled=payload.enabled)
    db.commit()
    return _view(db, user.workspace_id, provider)


def _test_intel(provider: str, key: str) -> tuple[bool, str]:
    timeout = get_settings().intel_timeout_seconds
    try:
        with httpx.Client(timeout=timeout) as client:
            if provider == "virustotal":
                response = client.get(f"{VT_BASE}/ip_addresses/8.8.8.8", headers={"x-apikey": key})
            else:
                response = client.get(f"{ABUSEIPDB_BASE}/check", params={"ipAddress": "8.8.8.8"}, headers={"Key": key, "Accept": "application/json"})
    except httpx.HTTPError:
        return False, f"{CATALOG[provider]['name']} could not be reached."
    if response.status_code == 200:
        return True, "Connected. The key was accepted."
    if response.status_code in {401, 403}:
        return False, "The API key was rejected."
    if response.status_code == 429:
        return False, "The key may be valid, but the provider's rate limit was reached."
    return False, f"The provider returned HTTP {response.status_code}."


@router.post("/{provider}/test")
def test_integration(provider: str, request: Request, user: Admin, db: DB) -> dict:
    _provider_or_404(provider)
    enforce_rate_limit(f"integration-test:{user.id}", 10, 60)
    if CATALOG[provider]["kind"] == "ai":
        instance = build_provider(db, user.workspace, provider)
        if instance is None:
            raise HTTPException(status_code=409, detail="No API key is configured for this provider.")
        try:
            ok, message = True, instance.test_connection()
        except AIError as exc:
            ok, message = False, exc.user_message
    else:
        key, _ = resolve_key(db, user.workspace_id, provider, _env_value(provider))
        if not key:
            raise HTTPException(status_code=409, detail="No API key is configured for this provider.")
        ok, message = _test_intel(provider, key)
    row = _row(db, user.workspace_id, provider)
    if row is None:
        row = Integration(workspace_id=user.workspace_id, provider=provider)
        db.add(row)
    row.last_tested_at, row.last_test_ok, row.last_test_message = utcnow(), ok, message[:300]
    audit(db, "integration.tested", user=user, request=request, target_type="integration", target_id=provider, ok=ok)
    db.commit()
    return _view(db, user.workspace_id, provider)


@router.post("/ingest/token")
def rotate_ingest_token(request: Request, user: Admin, db: DB) -> dict:
    """Issue a new ingestion token. It is shown once and only its hash is stored."""
    token = "sc_ingest_" + new_token()
    row = _row(db, user.workspace_id, "ingest")
    if row is None:
        row = Integration(workspace_id=user.workspace_id, provider="ingest")
        db.add(row)
    row.encrypted_key = hash_token(token)  # a digest here, not ciphertext: the token is never recoverable
    row.key_hint = "..." + token[-4:]
    row.enabled = True
    audit(db, "integration.ingest_token_rotated", user=user, request=request, target_type="integration", target_id="ingest")
    db.commit()
    return {"token": token, "key_hint": row.key_hint}


@router.delete("/ingest/token", status_code=204)
def revoke_ingest_token(request: Request, user: Admin, db: DB) -> Response:
    row = _row(db, user.workspace_id, "ingest")
    if row is not None:
        row.encrypted_key, row.key_hint, row.enabled = None, None, False
        audit(db, "integration.ingest_token_revoked", user=user, request=request, target_type="integration", target_id="ingest")
        db.commit()
    return Response(status_code=204)
