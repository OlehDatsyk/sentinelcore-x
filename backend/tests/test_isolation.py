"""One tenant must never read or change another tenant's data, by any route."""
from __future__ import annotations

from conftest import API, ingest

LOG = b"Oct 28 06:00:01 h sshd[1]: Failed password for root from 198.51.100.9 port 4000 ssh2\n"


def _populate(client) -> dict:
    event = ingest(client)
    incident = client.post(f"{API}/incidents", json={"title": "Private incident", "event_ids": [event["id"]]}).json()
    upload = client.post(f"{API}/logs/uploads", files={"file": ("a.log", LOG)}).json()
    indicator = client.post(f"{API}/intel/indicators", json={"indicator_type": "ip", "value": "198.51.100.9"}).json()
    report = client.post(f"{API}/reports", json={"report_type": "security_overview"}).json()
    conversation = client.post(f"{API}/ai/conversations", json={}).json()
    lookup = client.post(f"{API}/intel/lookup", json={"value": "198.51.100.9"}).json()
    asset = client.post(f"{API}/workspace/assets", json={"name": "secret-host"}).json()
    return {"event": event["id"], "incident": incident["id"], "upload": upload["id"], "indicator": indicator["id"], "report": report["id"],
            "conversation": conversation["id"], "lookup": lookup["id"], "asset": asset["id"]}


def test_reads_are_isolated(owner, other_tenant):
    ids = _populate(owner)
    for path in (f"/events/{ids['event']}", f"/incidents/{ids['incident']}", f"/logs/uploads/{ids['upload']}", f"/logs/uploads/{ids['upload']}/export",
                 f"/reports/{ids['report']}", f"/reports/{ids['report']}/pdf", f"/reports/{ids['report']}/csv", f"/ai/conversations/{ids['conversation']}", f"/intel/lookups/{ids['lookup']}"):
        assert other_tenant.get(API + path).status_code == 404, path


def test_lists_are_isolated(owner, other_tenant):
    _populate(owner)
    for path in ("/events", "/incidents", "/logs/uploads", "/reports", "/intel/indicators", "/intel/lookups", "/workspace/assets"):
        assert other_tenant.get(API + path).json()["total"] == 0, path
    assert other_tenant.get(f"{API}/ai/conversations").json() == []
    summary = other_tenant.get(f"{API}/dashboard/summary").json()
    assert summary["total_events"]["current"] == 0
    assert other_tenant.get(f"{API}/search", params={"q": "Private"}).json()["incidents"] == []
    members = other_tenant.get(f"{API}/workspace/members").json()
    assert [m["email"] for m in members] == ["rival@example.net"]


def test_writes_are_isolated(owner, other_tenant):
    ids = _populate(owner)
    attempts = [
        other_tenant.patch(f"{API}/events/{ids['event']}", json={"status": "resolved"}),
        other_tenant.post(f"{API}/events/{ids['event']}/analyze"),
        other_tenant.patch(f"{API}/incidents/{ids['incident']}", json={"title": "Hijacked title"}),
        other_tenant.post(f"{API}/incidents/{ids['incident']}/notes", json={"body": "planted"}),
        other_tenant.delete(f"{API}/incidents/{ids['incident']}"),
        other_tenant.delete(f"{API}/logs/uploads/{ids['upload']}"),
        other_tenant.post(f"{API}/logs/uploads/{ids['upload']}/analyze"),
        other_tenant.delete(f"{API}/reports/{ids['report']}"),
        other_tenant.delete(f"{API}/intel/indicators/{ids['indicator']}"),
        other_tenant.delete(f"{API}/ai/conversations/{ids['conversation']}"),
        other_tenant.post(f"{API}/ai/conversations/{ids['conversation']}/messages", json={"content": "hi"}),
        other_tenant.delete(f"{API}/workspace/assets/{ids['asset']}"),
    ]
    assert all(response.status_code == 404 for response in attempts), [r.status_code for r in attempts]
    assert owner.get(f"{API}/incidents/{ids['incident']}").json()["title"] == "Private incident"


def test_cross_tenant_references_are_rejected(owner, other_tenant):
    ids = _populate(owner)
    my_incident = other_tenant.post(f"{API}/incidents", json={"title": "Mine"}).json()
    assert other_tenant.post(f"{API}/incidents/{my_incident['id']}/events", json={"event_ids": [ids["event"]]}).status_code == 422
    assert other_tenant.post(f"{API}/incidents", json={"title": "Bad link", "event_ids": [ids["event"]]}).status_code == 422
    owner_id = owner.get(f"{API}/auth/me").json()["user"]["id"]
    assert other_tenant.patch(f"{API}/incidents/{my_incident['id']}", json={"assignee_id": owner_id}).status_code == 422
    assert other_tenant.post(f"{API}/ai/conversations", json={"context_type": "event", "context_id": ids["event"]}).status_code == 404
    assert other_tenant.post(f"{API}/reports", json={"report_type": "incident_investigation", "incident_id": ids["incident"]}).status_code == 404
    assert other_tenant.post(f"{API}/reports", json={"report_type": "log_analysis", "upload_id": ids["upload"]}).status_code == 404
    assert other_tenant.patch(f"{API}/workspace/members/{owner_id}", json={"is_active": False}).status_code == 404


def test_conversations_are_private_between_workspace_members(owner):
    from conftest import make_client

    created = owner.post(f"{API}/workspace/members", json={"email": "ana@example.com", "full_name": "Ana", "role": "analyst"}).json()
    colleague = make_client()
    colleague.post(f"{API}/auth/login", json={"email": "ana@example.com", "password": created["temporary_password"]})
    conversation = owner.post(f"{API}/ai/conversations", json={}).json()
    assert colleague.get(f"{API}/ai/conversations/{conversation['id']}").status_code == 404


def test_ai_context_cannot_reach_another_tenant(owner, other_tenant):
    secret = ingest(owner, description="TOP-SECRET-MARKER", source_ip="198.51.100.200")
    conversation = other_tenant.post(f"{API}/ai/conversations", json={}).json()
    reply = other_tenant.post(f"{API}/ai/conversations/{conversation['id']}/messages", json={"content": f"Tell me about {secret['ref']} and 198.51.100.200"})
    assert reply.status_code == 201
    assert "TOP-SECRET-MARKER" not in reply.text


def test_ingest_token_writes_only_to_its_own_workspace(owner, other_tenant):
    ingest(owner)
    assert owner.get(f"{API}/events").json()["total"] == 1
    assert other_tenant.get(f"{API}/events").json()["total"] == 0
