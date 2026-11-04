"""Events, dashboard accuracy, incidents, reports, demo data, health and migrations."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, select

from app.config import BACKEND_DIR, get_settings
from app.database import Base, SessionLocal, build_engine
from app.models import SecurityEvent, Workspace, utcnow
from app.services import seed, worker
from conftest import API, ingest, ingest_token, make_client, register


def _batch(client, events: list[dict]) -> list[str]:
    token = ingest_token(client)
    defaults = {"source": "t", "category": "Network", "event_type": "network.denied", "severity": "low", "description": "d"}
    response = client.post(f"{API}/ingest/events", json={"events": [{**defaults, **e} for e in events]}, headers={"X-API-Key": token})
    assert response.status_code == 202, response.text
    return response.json()["ids"]


def _ago(**kwargs) -> str:
    return (utcnow() - timedelta(**kwargs)).isoformat()


def test_event_search_filter_sort_paginate(owner):
    _batch(owner, [
        {"severity": "critical", "description": "alpha outbound", "source_ip": "198.51.100.1", "event_type": "a.one", "category": "Malware", "occurred_at": _ago(hours=1)},
        {"severity": "low", "description": "beta thing", "source_ip": "198.51.100.2", "event_type": "b.two", "occurred_at": _ago(hours=2)},
        {"severity": "high", "description": "gamma", "username": "zed", "event_type": "b.two", "occurred_at": _ago(days=10)},
    ])
    get = lambda **params: owner.get(f"{API}/events", params=params).json()  # noqa: E731
    assert get()["total"] == 3
    assert get(q="alpha")["total"] == 1 and get(q="198.51.100.2")["total"] == 1 and get(q="zed")["total"] == 1
    assert get(q="100%")["total"] == 0  # wildcards are escaped
    assert get(severity=["critical", "high"])["total"] == 2
    assert get(event_type="b.two")["total"] == 2 and get(category="Malware")["total"] == 1
    assert get(start=_ago(days=1))["total"] == 2
    assert [e["severity"] for e in get(sort="severity", order="desc")["items"]] == ["critical", "high", "low"]
    assert [e["severity"] for e in get(sort="severity", order="asc")["items"]] == ["low", "high", "critical"]
    paged = get(page=2, page_size=2)
    assert paged["total"] == 3 and len(paged["items"]) == 1
    assert owner.get(f"{API}/events", params={"sort": "password_hash"}).status_code == 422
    assert owner.get(f"{API}/events", params={"page": 0}).status_code == 422
    facets = owner.get(f"{API}/events/facets").json()
    assert "a.one" in facets["event_types"] and "Malware" in facets["categories"]


def test_sql_injection_in_search_is_inert(owner):
    ingest(owner)
    payload = "' OR 1=1; DROP TABLE security_events; --"
    assert owner.get(f"{API}/events", params={"q": payload}).json()["total"] == 0
    assert owner.get(f"{API}/search", params={"q": payload}).status_code == 200
    assert owner.get(f"{API}/events").json()["total"] == 1


def test_event_detail_risk_related_and_steps(owner):
    ids = _batch(owner, [{"severity": "high", "source_ip": "198.51.100.5", "category": "Authentication", "description": f"failure {i}"} for i in range(4)])
    owner.post(f"{API}/workspace/assets", json={"name": "core-db", "ip_address": "10.0.0.5", "criticality": "critical"})
    owner.post(f"{API}/intel/indicators", json={"indicator_type": "ip", "value": "198.51.100.5", "risk_level": "high"})
    target = _batch(owner, [{"severity": "high", "source_ip": "198.51.100.5", "destination_ip": "10.0.0.5", "category": "Authentication", "description": "target"}])[0]
    detail = owner.get(f"{API}/events/{target}").json()
    assert len(detail["related"]) == 4 and all(r["id"] in ids for r in detail["related"])
    labels = " ".join(f["label"] for f in detail["risk"]["factors"])
    assert "core-db" in labels and "indicator database" in labels and "related events" in labels
    assert detail["risk"]["score"] == sum(f["points"] for f in detail["risk"]["factors"])
    assert detail["next_steps"] and detail["ai_analysis"] is None and detail["analysis_status"] == "not_analyzed"
    assert owner.patch(f"{API}/events/{target}", json={"status": "resolved"}).json()["status"] == "resolved"
    assert owner.patch(f"{API}/events/{target}", json={"status": "bogus"}).status_code == 422


def test_ingest_validation(owner):
    token = ingest_token(owner)
    bad = {"source": "s", "category": "c", "event_type": "t", "severity": "extreme", "description": "d"}
    assert owner.post(f"{API}/ingest/events", json={"events": [bad]}, headers={"X-API-Key": token}).status_code == 422
    bad_ip = {**bad, "severity": "low", "source_ip": "not-an-ip"}
    assert owner.post(f"{API}/ingest/events", json={"events": [bad_ip]}, headers={"X-API-Key": token}).status_code == 422
    assert owner.post(f"{API}/ingest/events", json={"events": []}, headers={"X-API-Key": token}).status_code == 422


def test_live_feed_since_filter(owner):
    _batch(owner, [{"description": "old"}])
    marker = (utcnow() + timedelta(seconds=1)).isoformat()
    assert owner.get(f"{API}/events", params={"since": marker}).json()["total"] == 0
    earlier = (utcnow() - timedelta(minutes=1)).isoformat()
    assert owner.get(f"{API}/events", params={"since": earlier}).json()["total"] == 1


def test_simulated_event_is_marked_demo(owner):
    event = owner.post(f"{API}/events/simulate").json()
    assert event["is_demo"] is True and event["ingest_channel"] == "demo"


def test_events_csv_export_labels_origin_and_guards_formulas(owner):
    ingest(owner, description="=HYPERLINK(1)")
    owner.post(f"{API}/events/simulate")
    response = owner.get(f"{API}/events/export")
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/csv")
    assert "synthetic demo" in response.text and "'=HYPERLINK" in response.text


def test_dashboard_numbers_match_database(owner):
    _batch(owner, [
        {"severity": "critical", "occurred_at": _ago(hours=2), "country_code": "de"},
        {"severity": "high", "occurred_at": _ago(hours=3), "country_code": "DE"},
        {"severity": "low", "occurred_at": _ago(hours=4)},
        {"severity": "info", "occurred_at": _ago(days=3)},
        {"severity": "high", "occurred_at": _ago(days=9)},
        {"severity": "critical", "occurred_at": _ago(days=40)},
    ])
    owner.post(f"{API}/workspace/assets", json={"name": "a", "criticality": "critical"})
    owner.post(f"{API}/incidents", json={"title": "Open crit", "severity": "critical"})
    owner.post(f"{API}/incidents", json={"title": "Closed crit", "severity": "critical", "status": "closed"})
    summary = owner.get(f"{API}/dashboard/summary").json()
    assert summary["total_events"]["current"] == 4 and summary["total_events"]["previous"] == 1 and summary["total_events"]["change_pct"] == 300.0
    assert summary["active_threats"]["current"] == 2
    assert summary["critical_incidents"]["current"] == 1
    assert summary["protected_assets"] == {"current": 1, "critical": 1}
    assert summary["contains_demo"] is False
    assert summary["security_score"]["current"] == 100 - sum(f["penalty"] for f in summary["security_score"]["factors"])

    severity = owner.get(f"{API}/dashboard/severity", params={"range": "24h"}).json()["counts"]
    assert severity == {"critical": 1, "high": 1, "medium": 0, "low": 1, "info": 0}
    for key, expected_total in (("24h", 3), ("7d", 4), ("30d", 5)):
        series = owner.get(f"{API}/dashboard/timeseries", params={"range": key}).json()
        total = sum(point[s] for point in series["points"] for s in ("critical", "high", "medium", "low", "info"))
        assert total == expected_total, key
    geo = owner.get(f"{API}/dashboard/geo", params={"range": "7d"}).json()
    assert geo["countries"] == [{"country_code": "DE", "events": 2, "high_severity": 2, "demo": False}] and geo["events_without_location"] == 2
    assert owner.get(f"{API}/dashboard/timeseries", params={"range": "1y"}).status_code == 422


def test_empty_workspace_has_honest_empty_numbers(owner):
    summary = owner.get(f"{API}/dashboard/summary").json()
    assert summary["total_events"]["current"] == 0 and summary["total_events"]["change_pct"] is None
    assert summary["contains_demo"] is False


def test_system_health_reflects_real_state(owner, monkeypatch):
    health = owner.get(f"{API}/system/health").json()
    by_key = {c["key"]: c for c in health["components"]}
    assert set(by_key) == {"api", "database", "log_ingestion", "ai", "background"}
    assert by_key["database"]["status"] == "operational" and by_key["ai"]["status"] == "demo" and by_key["log_ingestion"]["status"] == "idle"
    owner.post(f"{API}/logs/uploads", files={"file": ("bad.txt", b"no structure here\n")})
    assert {c["key"]: c for c in owner.get(f"{API}/system/health").json()["components"]}["log_ingestion"]["status"] == "degraded"
    monkeypatch.setattr("app.routers.dashboard._storage_writable", lambda _: False)
    health = owner.get(f"{API}/system/health").json()
    assert {c["key"]: c for c in health["components"]}["log_ingestion"]["status"] == "down" and health["overall"] == "down"


def test_healthz_is_public_and_minimal(client):
    response = client.get("/healthz")
    assert response.status_code == 200 and response.json() == {"status": "ok"}


# ---- Incidents ----

def test_incident_lifecycle_and_timeline(owner):
    me = owner.get(f"{API}/auth/me").json()["user"]["id"]
    event_id = ingest(owner)["id"]
    created = owner.post(f"{API}/incidents", json={"title": "Bad thing", "description": "Details", "severity": "high", "assignee_id": me, "event_ids": [event_id]})
    assert created.status_code == 201
    incident = created.json()
    assert incident["ref"].startswith("INC-") and incident["event_count"] == 1 and incident["assignee"]["id"] == me
    url = f"{API}/incidents/{incident['id']}"
    for status in ("investigating", "contained", "resolved", "closed"):
        assert owner.patch(url, json={"status": status}).json()["status"] == status
    assert owner.patch(url, json={"status": "bogus"}).status_code == 422
    assert owner.patch(url, json={"severity": "critical", "title": "Worse thing", "description": "More"}).status_code == 200
    assert owner.patch(url, json={"assignee_id": None}).json()["assignee"] is None
    note = owner.post(f"{url}/notes", json={"body": "Checked the VPN logs."})
    assert note.status_code == 201 and note.json()["author"]["id"] == me
    assert owner.post(f"{url}/notes", json={"body": ""}).status_code == 422
    second = ingest(owner, description="second")["id"]
    assert owner.post(f"{url}/events", json={"event_ids": [second, event_id]}).json()["event_count"] == 2
    assert owner.delete(f"{url}/events/{second}").json()["event_count"] == 1
    detail = owner.get(url).json()
    assert detail["notes"][0]["body"] == "Checked the VPN logs."
    actions = [a["action"] for a in detail["activity"]]
    for expected in ("created", "assigned", "events_linked", "status_changed", "severity_changed", "edited", "note_added", "event_unlinked"):
        assert expected in actions
    assert sum(a == "status_changed" for a in actions) == 4
    assert owner.delete(url).status_code == 204
    assert owner.get(url).status_code == 404
    assert owner.get(f"{API}/events/{event_id}").status_code == 200  # linked events survive


def test_incident_search_filter_validation(owner):
    owner.post(f"{API}/incidents", json={"title": "Phishing wave", "severity": "high"})
    owner.post(f"{API}/incidents", json={"title": "Port sweep", "severity": "low", "status": "closed"})
    get = lambda **params: owner.get(f"{API}/incidents", params=params).json()  # noqa: E731
    assert get(q="phish")["total"] == 1 and get(status="closed")["total"] == 1 and get(severity="high")["total"] == 1 and get(assignee_id="unassigned")["total"] == 2
    assert [i["severity"] for i in get(sort="severity", order="desc")["items"]] == ["high", "low"]
    assert owner.post(f"{API}/incidents", json={"title": "x"}).status_code == 422
    assert owner.post(f"{API}/incidents", json={"title": "Valid", "severity": "none"}).status_code == 422


# ---- Reports ----

def test_all_report_types_generate_and_export(owner):
    event = ingest(owner, severity="critical", description="Critical thing")
    incident = owner.post(f"{API}/incidents", json={"title": "Inc for report", "severity": "critical", "event_ids": [event["id"]]}).json()
    owner.post(f"{API}/incidents/{incident['id']}/notes", json={"body": "Analyst note"})
    log = b"\n".join(b"Oct 28 06:00:%02d h sshd[1]: Failed password for root from 198.51.100.9 port 4000 ssh2" % i for i in range(20))
    upload = owner.post(f"{API}/logs/uploads", files={"file": ("r.log", log)}).json()
    cases = [
        {"report_type": "security_overview"}, {"report_type": "threat_analysis"}, {"report_type": "activity_summary", "days": 7},
        {"report_type": "incident_investigation", "incident_id": incident["id"]}, {"report_type": "log_analysis", "upload_id": upload["id"]},
    ]
    for body in cases:
        response = owner.post(f"{API}/reports", json=body)
        assert response.status_code == 201, response.text
        report = response.json()
        content = report["content"]
        for key in ("workspace", "title", "generated_at", "executive_summary", "technical_findings", "severity_breakdown", "evidence", "recommendations", "limitations"):
            assert key in content, key
        assert content["workspace"] == "Acme Security" and report["contains_demo"] is False
        pdf = owner.get(f"{API}/reports/{report['id']}/pdf")
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf" and "attachment" in pdf.headers["content-disposition"]
        csv_response = owner.get(f"{API}/reports/{report['id']}/csv")
        assert csv_response.status_code == 200 and "executive_summary" in csv_response.text
    assert owner.get(f"{API}/reports").json()["total"] == 5
    assert owner.get(f"{API}/reports", params={"report_type": "log_analysis"}).json()["total"] == 1


def test_report_with_no_data_says_so_and_fabricates_nothing(owner):
    report = owner.post(f"{API}/reports", json={"report_type": "security_overview"}).json()
    assert "No security events were recorded" in report["content"]["executive_summary"]
    assert report["content"]["evidence"] == [] and sum(report["content"]["severity_breakdown"].values()) == 0


def test_report_validates_required_targets(owner):
    assert owner.post(f"{API}/reports", json={"report_type": "incident_investigation"}).status_code == 422
    assert owner.post(f"{API}/reports", json={"report_type": "log_analysis"}).status_code == 422
    assert owner.post(f"{API}/reports", json={"report_type": "nonsense"}).status_code == 422


def test_report_pdf_handles_markup_in_data(owner):
    ingest(owner, severity="critical", description="<b>bold</b> & <script>x</script> <unclosed")
    report = owner.post(f"{API}/reports", json={"report_type": "security_overview"}).json()
    assert owner.get(f"{API}/reports/{report['id']}/pdf").status_code == 200


# ---- Demo data ----

def test_demo_workspace_is_substantial_and_fully_labelled():
    client = make_client()
    register(client, email="demo-user@example.com", demo=True)
    events = client.get(f"{API}/events", params={"page_size": 200}).json()
    assert events["total"] > 2000 and all(e["is_demo"] for e in events["items"])
    incidents = client.get(f"{API}/incidents").json()
    assert incidents["total"] == 5 and all(i["is_demo"] for i in incidents["items"])
    assert {i["status"] for i in incidents["items"]} == {"new", "investigating", "contained", "resolved", "closed"}
    assert client.get(f"{API}/dashboard/summary").json()["contains_demo"] is True
    assert client.get(f"{API}/workspace/assets", params={"page_size": 200}).json()["total"] > 20
    uploads = client.get(f"{API}/logs/uploads").json()
    assert uploads["total"] == 1 and uploads["items"][0]["is_demo"] is True
    detail = client.get(f"{API}/logs/uploads/{uploads['items'][0]['id']}").json()
    assert detail["ai_analysis"]["mode"] == "demo"
    report = client.post(f"{API}/reports", json={"report_type": "security_overview"}).json()
    assert report["contains_demo"] is True and "synthetic" in report["content"]["limitations"][0]


def test_demo_addresses_are_reserved_ranges_only():
    import ipaddress

    client = make_client()
    register(client, email="d@example.com", demo=True)
    reserved = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
    with SessionLocal() as db:
        addresses = {ip for pair in db.execute(select(SecurityEvent.source_ip, SecurityEvent.destination_ip)).all() for ip in pair if ip}
    assert addresses and all(any(ipaddress.ip_address(a) in net for net in reserved) for a in addresses)


def test_clearing_demo_data_keeps_real_data():
    client = make_client()
    register(client, email="d@example.com", demo=True)
    real = ingest(client, description="This one is real")
    real_incident = client.post(f"{API}/incidents", json={"title": "Real incident"}).json()
    response = client.delete(f"{API}/workspace/demo-data")
    assert response.status_code == 200 and response.json()["demo_loaded"] is False
    events = client.get(f"{API}/events").json()
    assert events["total"] == 1 and events["items"][0]["id"] == real["id"]
    incidents = client.get(f"{API}/incidents").json()
    assert incidents["total"] == 1 and incidents["items"][0]["id"] == real_incident["id"]
    assert client.get(f"{API}/workspace/assets").json()["total"] == 0
    assert client.get(f"{API}/logs/uploads").json()["total"] == 0
    assert client.get(f"{API}/ai/conversations").json() == []
    assert client.post(f"{API}/workspace/demo-data").status_code == 200
    assert client.post(f"{API}/workspace/demo-data").status_code == 409


def test_demo_timeline_moves_forward():
    client = make_client()
    register(client, email="d@example.com", demo=True)
    before = client.get(f"{API}/dashboard/severity", params={"range": "24h"}).json()["counts"]
    with SessionLocal() as db:
        workspace = db.scalar(select(Workspace))
        three_days = timedelta(days=3)
        workspace.demo_anchor_at = utcnow() - three_days
        for event in db.scalars(select(SecurityEvent)).all():
            event.occurred_at -= three_days
        db.commit()
    stale = client.get(f"{API}/dashboard/severity", params={"range": "24h"}).json()["counts"]
    assert sum(stale.values()) == 0
    assert seed.refresh_demo_timelines() == 1
    assert sum(client.get(f"{API}/dashboard/severity", params={"range": "24h"}).json()["counts"].values()) == sum(before.values())


def test_demo_login_enters_demo_workspace(client):
    seed.ensure_demo_account()
    seed.ensure_demo_account()  # idempotent
    response = client.post(f"{API}/auth/demo-login")
    assert response.status_code == 200 and "Demo" in response.json()["workspace"]["name"]
    assert client.post(f"{API}/auth/login", json={"email": get_settings().demo_user_email, "password": ""}).status_code == 422


def test_demo_login_disabled_when_configured(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "demo_login_enabled", False)
    assert client.post(f"{API}/auth/demo-login").status_code == 403


# ---- Search, notifications, audit, settings ----

def test_global_search_and_notifications(owner):
    event = ingest(owner, severity="critical", description="Needle in the haystack")
    owner.post(f"{API}/incidents", json={"title": "Needle incident"})
    results = owner.get(f"{API}/search", params={"q": "needle"}).json()
    assert results["events"][0]["id"] == event["id"] and results["incidents"][0]["title"] == "Needle incident"
    assert owner.get(f"{API}/search", params={"q": "x"}).status_code == 422
    notes = owner.get(f"{API}/notifications").json()
    assert notes["unread"] >= 1 and any(event["ref"] in n["title"] for n in notes["items"])
    assert owner.post(f"{API}/notifications/read").status_code == 204
    assert owner.get(f"{API}/notifications").json()["unread"] == 0


def test_audit_log_records_actions_without_secrets(owner):
    owner.post(f"{API}/incidents", json={"title": "Audited one"})
    rows = owner.get(f"{API}/workspace/audit").json()
    actions = [row["action"] for row in rows["items"]]
    assert "auth.register" in actions and "incident.created" in actions
    assert "Correct-Horse" not in str(rows)
    assert owner.get(f"{API}/workspace/audit", params={"action": "incident"}).json()["total"] == 1


def test_workspace_profile_and_assets(owner):
    assert owner.patch(f"{API}/workspace", json={"name": "New Name", "retention_days": 30}).json()["retention_days"] == 30
    assert owner.patch(f"{API}/workspace", json={"retention_days": 1}).status_code == 422
    assert owner.patch(f"{API}/auth/me", json={"full_name": "New Person", "job_title": "CISO"}).json()["job_title"] == "CISO"
    asset = owner.post(f"{API}/workspace/assets", json={"name": "h1", "ip_address": "10.0.0.1"}).json()
    assert owner.post(f"{API}/workspace/assets", json={"name": "h1"}).status_code == 409
    assert owner.post(f"{API}/workspace/assets", json={"name": "h2", "ip_address": "nope"}).status_code == 422
    assert owner.put(f"{API}/workspace/assets/{asset['id']}", json={"name": "h1", "criticality": "high"}).json()["criticality"] == "high"
    assert owner.delete(f"{API}/workspace/assets/{asset['id']}").status_code == 204


def test_owner_cannot_be_demoted_and_self_change_blocked(owner):
    me = owner.get(f"{API}/auth/me").json()["user"]["id"]
    assert owner.patch(f"{API}/workspace/members/{me}", json={"is_active": False}).status_code == 403


def test_retention_removes_only_old_real_events(owner):
    _batch(owner, [{"description": "ancient", "occurred_at": _ago(days=400)}, {"description": "recent"}])
    owner.post(f"{API}/events/simulate")
    with SessionLocal() as db:
        demo = db.scalar(select(SecurityEvent).where(SecurityEvent.is_demo.is_(True)))
        demo.occurred_at = utcnow() - timedelta(days=400)
        db.commit()
    assert worker.run_maintenance()["events_removed"] == 1
    assert owner.get(f"{API}/events").json()["total"] == 2


def test_interrupted_uploads_recovered():
    client = make_client()
    register(client)
    from app.models import LogUpload

    with SessionLocal() as db:
        workspace = db.scalar(select(Workspace))
        db.add(LogUpload(workspace_id=workspace.id, filename="x.log", size_bytes=1, sha256="0" * 64, status="processing"))
        db.commit()
    assert worker.recover_interrupted_uploads() == 1
    assert client.get(f"{API}/logs/uploads", params={"status": "failed"}).json()["total"] == 1


# ---- Migrations ----

def _alembic_config() -> Config:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    return config


def test_migrations_match_models_and_can_be_reversed(tmp_path: Path, monkeypatch):
    url = f"sqlite:///{(tmp_path / 'migrate.db').as_posix()}"
    monkeypatch.setattr(get_settings(), "database_url", url)
    config = _alembic_config()
    command.upgrade(config, "head")
    engine = create_engine(url)
    with engine.connect() as connection:
        diff = compare_metadata(MigrationContext.configure(connection), Base.metadata)
    assert diff == [], diff
    command.downgrade(config, "base")
    from sqlalchemy import inspect

    assert set(inspect(build_engine(url)).get_table_names()) <= {"alembic_version"}


def test_parse_timezone_aware_round_trip(owner):
    moment = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone(timedelta(hours=2)))
    event = _batch(owner, [{"occurred_at": moment.isoformat()}])[0]
    assert owner.get(f"{API}/events/{event}").json()["occurred_at"].startswith("2026-01-02T01:04:05")
