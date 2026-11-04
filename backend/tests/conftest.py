"""Test fixtures. The environment is set before the app is imported, so a developer's .env and API keys are never used."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

_tmp = Path(tempfile.mkdtemp(prefix="sentinelcore-tests-"))
os.environ.update({
    "ENVIRONMENT": "test",
    "DATABASE_URL": os.environ.get("TEST_DATABASE_URL", f"sqlite:///{(_tmp / 'test.db').as_posix()}"),
    "DATA_DIR": str(_tmp),
    "SECRET_KEY": "test-secret-key-that-is-long-enough-to-be-valid",
    "EXPOSE_RESET_TOKEN": "true",
    "RATE_LIMIT_ENABLED": "false",
    "SEED_DEMO_ACCOUNT": "true",
    "ANTHROPIC_API_KEY": "", "OPENAI_API_KEY": "", "GEMINI_API_KEY": "", "VIRUSTOTAL_API_KEY": "", "ABUSEIPDB_API_KEY": "", "AI_PROVIDER": "auto",
    "SMTP_HOST": "",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.security import limiter  # noqa: E402

PASSWORD = "Correct-Horse-42-Battery"
API = "/api/v1"


@pytest.fixture(autouse=True)
def fresh_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    limiter.reset()
    yield


def make_client() -> TestClient:
    return TestClient(app, headers={"X-SentinelCore-Client": "web"}, raise_server_exceptions=False)


def register(client: TestClient, email: str = "owner@example.com", workspace: str = "Acme Security", demo: bool = False) -> dict:
    response = client.post(f"{API}/auth/register", json={"email": email, "full_name": "Olive Owner", "workspace_name": workspace, "password": PASSWORD, "load_demo_data": demo})
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture
def client() -> TestClient:
    return make_client()


@pytest.fixture
def owner(client: TestClient) -> TestClient:
    register(client)
    return client


@pytest.fixture
def other_tenant() -> TestClient:
    second = make_client()
    register(second, email="rival@example.net", workspace="Rival Corp")
    return second


def ingest_token(client: TestClient) -> str:
    return client.post(f"{API}/integrations/ingest/token").json()["token"]


def ingest(client: TestClient, **overrides) -> dict:
    """Create a real, non-demo event through the ingestion API."""
    token = ingest_token(client)
    body = {"source": "unit-test", "category": "Authentication", "event_type": "auth.failure", "severity": "high", "description": "Failed login for alice", "source_ip": "198.51.100.9", **overrides}
    response = client.post(f"{API}/ingest/events", json={"events": [body]}, headers={"X-API-Key": token})
    assert response.status_code == 202, response.text
    return client.get(f"{API}/events/{response.json()['ids'][0]}").json()
