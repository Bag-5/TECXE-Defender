"""Backend tests for Phases 37-58."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from tecxe_api.core.security import hash_password
from tecxe_api.detection.sigma import SigmaError, compile_sigma, sigma_matches
from tecxe_api.detection.simulation import run_scenarios
from tecxe_api.models import BehaviorBaseline, Endpoint, Ioc, SoftwareItem, User, Vulnerability
from tecxe_api.services import agent_ops, vulns
from tecxe_api.services.intel import parse_feed, upsert_iocs
from tests.conftest import auth, login


def _event(event_type: str, source: str, payload: dict, occurred_at: datetime | None = None) -> dict:
    return {
        "event_id": str(uuid.uuid4()),
        "schema_version": "1.0",
        "source": source,
        "category": source,
        "event_type": event_type,
        "occurred_at": (occurred_at or datetime.now(timezone.utc)).isoformat(),
        "payload": payload,
    }


def _post(client: TestClient, agent: dict, events: list[dict]) -> None:
    r = client.post("/api/v1/agent/events", headers=agent["headers"], json={"events": events})
    assert r.status_code == 200, r.text


def _alerts(client: TestClient, token: str) -> list[dict]:
    return client.get("/api/v1/alerts", headers=auth(token)).json()


SIGMA = """
title: Whoami execution
id: 11111111-2222-3333-4444-555555555555
status: test
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\\whoami.exe'
  filter:
    User|startswith: 'NT AUTHORITY'
  condition: selection and not filter
level: medium
tags: [attack.discovery, attack.t1033]
"""


@pytest.fixture()
def second_admin(app) -> str:  # type: ignore[no-untyped-def]
    with app.state.session_factory() as db:
        db.add(User(email="admin2@example.com", full_name="Admin Two", password_hash=hash_password("Second-Admin-Passw0rd!"), role="admin", is_active=True))
        db.commit()
    return "admin2@example.com"


# ------------------------------------------------------------------ 45 Sigma
def test_sigma_compile_and_match() -> None:
    rule = compile_sigma(SIGMA)
    assert rule["event_types"] == ["process.started"] and rule["techniques"] == ["T1033"]
    det = rule["condition"]["detection"]
    assert sigma_matches(det, {"exe": "C:\\Windows\\System32\\whoami.exe", "username": "alice"})
    assert not sigma_matches(det, {"exe": "C:\\Windows\\System32\\whoami.exe", "username": "NT AUTHORITY\\SYSTEM"})
    assert not sigma_matches(det, {"exe": "C:\\Windows\\notepad.exe"})


def test_sigma_conditions_and_modifiers() -> None:
    det = {
        "sel_a": {"CommandLine|contains|all": ["-nop", "-w hidden"]},
        "sel_b": [{"DestinationIp|cidr": "10.0.0.0/8"}, {"DestinationPort": [4444, 1337]}],
        "condition": "1 of sel_* and not sel_b",
    }
    assert sigma_matches(det, {"cmdline": "powershell -nop -w hidden -c x", "remote_ip": "8.8.8.8"})
    assert not sigma_matches(det, {"cmdline": "powershell -nop -w hidden", "remote_ip": "10.1.2.3"})
    with pytest.raises(SigmaError):
        compile_sigma(SIGMA.replace("selection and not filter", "selection | count() > 5"))
    with pytest.raises(SigmaError):
        compile_sigma(SIGMA.replace("process_creation", "webserver"))


# ------------------------------------------------------------------ 50 lifecycle + 52 suppression
def test_rule_lifecycle_shadow_then_two_person_activation(client, admin_token, enrolled_agent, second_admin) -> None:  # type: ignore[no-untyped-def]
    body = {"id": "CUST-WHOAMI", "sigma_yaml": SIGMA, "tests": [
        {"event_type": "process.started", "payload": {"exe": "c:\\x\\whoami.exe", "username": "bob"}, "expect": True},
        {"event_type": "process.started", "payload": {"exe": "c:\\x\\calc.exe"}, "expect": False},
    ]}
    r = client.post("/api/v1/rules", json=body, headers=auth(admin_token))
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "draft"

    bad = {**body, "id": "CUST-BAD", "tests": [{"event_type": "process.started", "payload": {"exe": "calc.exe"}, "expect": True}]}
    assert client.post("/api/v1/rules", json=bad, headers=auth(admin_token)).status_code == 400

    # Shadow mode: detections recorded, no alerts.
    assert client.post("/api/v1/rules/CUST-WHOAMI/status", json={"status": "shadow"}, headers=auth(admin_token)).status_code == 200
    _post(client, enrolled_agent, [_event("process.started", "process", {"exe": "C:\\w\\whoami.exe", "username": "bob"})])
    assert not [a for a in _alerts(client, admin_token) if a["rule_id"] == "CUST-WHOAMI"]
    dets = client.get("/api/v1/detections", headers=auth(admin_token)).json()
    assert any(d["rule_id"] == "CUST-WHOAMI" for d in dets)

    # The author cannot activate their own rule; another admin can.
    assert client.post("/api/v1/rules/CUST-WHOAMI/status", json={"status": "active"}, headers=auth(admin_token)).status_code == 403
    other = login(client, second_admin, "Second-Admin-Passw0rd!")["access_token"]
    assert client.post("/api/v1/rules/CUST-WHOAMI/status", json={"status": "active"}, headers=auth(other)).status_code == 200
    _post(client, enrolled_agent, [_event("process.started", "process", {"exe": "C:\\w\\whoami.exe", "username": "eve"})])
    assert [a for a in _alerts(client, admin_token) if a["rule_id"] == "CUST-WHOAMI"]

    # Suppress for one user: no new alert, hit counted.
    sup = client.post("/api/v1/suppressions", json={"rule_id": "CUST-WHOAMI", "match": {"username": "svc_scan"}, "reason": "approved scanner"}, headers=auth(admin_token))
    assert sup.status_code == 201
    before = len(_alerts(client, admin_token))
    _post(client, enrolled_agent, [_event("process.started", "process", {"exe": "C:\\w\\whoami.exe", "username": "svc_scan"})])
    assert len(_alerts(client, admin_token)) == before
    assert client.get("/api/v1/suppressions", headers=auth(admin_token)).json()[0]["hit_count"] == 1

    hist = client.get("/api/v1/rules/CUST-WHOAMI", headers=auth(admin_token)).json()["history"]
    assert [h["status"] for h in hist][:2] == ["active", "shadow"]
    stats = {s["rule_id"]: s for s in client.get("/api/v1/rules-stats", headers=auth(admin_token)).json()}
    assert stats["CUST-WHOAMI"]["alerts"] == 1


def test_builtin_rule_can_be_disabled(client, admin_token, enrolled_agent) -> None:  # type: ignore[no-untyped-def]
    assert client.post("/api/v1/rules/TD-PROC-005/status", json={"status": "disabled"}, headers=auth(admin_token)).status_code == 200
    _post(client, enrolled_agent, [_event("process.started", "process", {"pid": 1, "indicators": ["lolbin_download"]})])
    assert not [a for a in _alerts(client, admin_token) if a["rule_id"] == "TD-PROC-005"]


def test_analyst_cannot_activate_rules(client, analyst_token) -> None:  # type: ignore[no-untyped-def]
    assert client.post("/api/v1/rules/TD-PROC-005/status", json={"status": "active"}, headers=auth(analyst_token)).status_code == 403


# ------------------------------------------------------------------ 47 / 51
def test_attack_coverage_and_simulation(client, admin_token) -> None:  # type: ignore[no-untyped-def]
    cov = client.get("/api/v1/attack/coverage", headers=auth(admin_token)).json()
    execution = next(t for t in cov["tactics"] if t["tactic"] == "TA0002")
    assert any(c["technique"] == "T1059.001" for c in execution["techniques"])
    assert cov["techniques_covered"] >= 10
    assert all(r["passed"] for r in run_scenarios()), run_scenarios()


# ------------------------------------------------------------------ 54-55 intel
def test_feed_parsers() -> None:
    assert list(parse_feed("txt", "# c\n1.2.3.4\nevil.example.com\n" + "a" * 64)) == [
        ("ipv4", "1.2.3.4", ""), ("domain", "evil.example.com", ""), ("sha256", "a" * 64, "")]
    csv_text = '# urlhaus\n"1","2026-01-01","http://bad.example/x.exe","online"\n'
    assert list(parse_feed("csv", csv_text)) == [("url", "http://bad.example/x.exe", "")]
    stix = json.dumps({"type": "bundle", "objects": [
        {"type": "indicator", "name": "C2", "pattern": "[ipv4-addr:value = '9.9.9.9']"},
        {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = '" + "B" * 64 + "']"},
        {"type": "malware", "name": "x"}]})
    assert list(parse_feed("stix", stix)) == [("ipv4", "9.9.9.9", "C2"), ("sha256", "b" * 64, "")]


def test_ioc_match_at_ingest_and_retro(client, admin_token, enrolled_agent, app) -> None:  # type: ignore[no-untyped-def]
    bad_hash = "c" * 64
    # Event arrives before the IOC exists -> no alert.
    _post(client, enrolled_agent, [_event("network.connection_opened", "network", {"remote_ip": "203.0.113.9", "pid": 5})])
    r = client.post("/api/v1/intel/iocs", json={"value": bad_hash, "description": "test malware"}, headers=auth(admin_token))
    assert r.status_code == 201 and r.json()["type"] == "sha256"
    assert client.post("/api/v1/intel/iocs/bulk", json={"values": ["203.0.113.9", "not an ioc"]}, headers=auth(admin_token)).json() == {"accepted": 1, "new": 1, "rejected": 1}
    # New event with the hash -> immediate alert.
    _post(client, enrolled_agent, [_event("process.started", "process", {"pid": 6, "sha256": bad_hash.upper()})])
    assert any(a["rule_id"] == "TD-IOC-001" for a in _alerts(client, admin_token))
    # Retro-match finds the earlier connection.
    res = client.post("/api/v1/intel/retro-match", headers=auth(admin_token)).json()
    assert res["hits"] == 1 and res["alerts"] == 1
    assert any(a["rule_id"] == "TD-IOC-002" for a in _alerts(client, admin_token))


def test_enrichment_local(client, admin_token, app) -> None:  # type: ignore[no-untyped-def]
    with app.state.session_factory() as db:
        upsert_iocs(db, [("ipv4", "198.51.100.7", "")], source="feed:test")
        db.commit()
    r = client.get("/api/v1/enrichment", params={"value": "198.51.100.7"}, headers=auth(admin_token)).json()
    assert r["type"] == "ipv4" and r["verdict"] == "malicious" and r["threat_intel"][0]["source"] == "feed:test"
    assert r["ip"]["scope"] == "private"  # 198.51.100.0/24 is a documentation range
    again = client.get("/api/v1/enrichment", params={"value": "198.51.100.7"}, headers=auth(admin_token)).json()
    assert again["cached"] is True
    assert client.get("/api/v1/enrichment", params={"value": "???"}, headers=auth(admin_token)).status_code == 400


# ------------------------------------------------------------------ 49 anomalies
def test_baseline_flags_new_process_after_learning(client, admin_token, enrolled_agent, app) -> None:  # type: ignore[no-untyped-def]
    endpoint_id = uuid.UUID(enrolled_agent["endpoint_id"])
    old = datetime.now(timezone.utc) - timedelta(days=10)
    with app.state.session_factory() as db:
        db.add(BehaviorBaseline(endpoint_id=endpoint_id, kind="process", value="c:\\windows\\explorer.exe", count=100, first_seen=old, last_seen=old))
        db.commit()
    _post(client, enrolled_agent, [_event("process.started", "process", {"exe": "C:\\Windows\\explorer.exe"})])
    assert not [a for a in _alerts(client, admin_token) if a["rule_id"] == "TD-ANOM-001"]
    _post(client, enrolled_agent, [_event("process.started", "process", {"exe": "C:\\Tools\\never-seen.exe"})])
    assert [a for a in _alerts(client, admin_token) if a["rule_id"] == "TD-ANOM-001"]


# ------------------------------------------------------------------ 37 / 38 / 44 agent ops
def test_heartbeat_integrity_alert_once(client, admin_token, enrolled_agent) -> None:  # type: ignore[no-untyped-def]
    hb = {"agent_version": "0.1.0", "integrity": {"status": "tampered", "manifest_sha256": "x", "changed_files": ["runner.py"]}}
    for _ in range(2):
        r = client.post("/api/v1/agent/heartbeat", headers=enrolled_agent["headers"], json=hb)
        assert r.status_code == 200 and r.json()["policy_version"] == 1
    assert len([a for a in _alerts(client, admin_token) if a["rule_id"] == "TD-AGENT-001"]) == 1


def test_heartbeat_gap_alert(client, admin_token, enrolled_agent, app) -> None:  # type: ignore[no-untyped-def]
    with app.state.session_factory() as db:
        ep = db.get(Endpoint, uuid.UUID(enrolled_agent["endpoint_id"]))
        ep.last_seen_at = datetime.now(timezone.utc) - timedelta(hours=2)
        db.commit()
        assert agent_ops.heartbeat_gap_check(db, 15) == 1
        assert agent_ops.heartbeat_gap_check(db, 15) == 0
    assert [a for a in _alerts(client, admin_token) if a["rule_id"] == "TD-AGENT-002"]


def test_uninstall_token_single_use(client, admin_token, enrolled_agent) -> None:  # type: ignore[no-untyped-def]
    token = client.post(f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}/uninstall-token", headers=auth(admin_token)).json()["token"]
    verify = lambda t: client.post("/api/v1/agent/uninstall/verify", headers=enrolled_agent["headers"], json={"token": t}).json()["allowed"]  # noqa: E731
    assert verify("wrong") is False
    assert verify(token) is True
    assert verify(token) is False


def test_policy_roundtrip_and_validation(client, admin_token, analyst_token, enrolled_agent) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/api/v1/agent/policy", headers=enrolled_agent["headers"]).json()["version"] == 1
    bad = {"local_enforcement": {"enabled": True, "block_indicators": ["rare_process_for_host"]}}
    assert client.put("/api/v1/agent-policy", json=bad, headers=auth(admin_token)).status_code == 400
    good = {"local_enforcement": {"enabled": True, "block_indicators": ["lolbin_download"]}}
    assert client.put("/api/v1/agent-policy", json=good, headers=auth(analyst_token)).status_code == 403
    assert client.put("/api/v1/agent-policy", json=good, headers=auth(admin_token)).json()["version"] == 2
    assert client.get("/api/v1/agent/policy", headers=enrolled_agent["headers"]).json()["local_enforcement"]["enabled"] is True


def test_update_manifest_publish(client, admin_token, enrolled_agent) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/api/v1/agent/update", headers=enrolled_agent["headers"]).json() == {"manifest": None}
    manifest = {"version": "0.2.0", "sha256": "a" * 64, "size": 10, "url": "/api/v1/agent/update/package", "rollout_percent": 10, "signature": "sig"}
    assert client.post("/api/v1/agent-updates", json={"manifest": {"version": "1"}}, headers=auth(admin_token)).status_code == 400
    assert client.post("/api/v1/agent-updates", json={"manifest": manifest, "package_path": "../x"}, headers=auth(admin_token)).status_code == 400
    assert client.post("/api/v1/agent-updates", json={"manifest": manifest, "package_path": "a.whl"}, headers=auth(admin_token)).status_code == 201
    assert client.get("/api/v1/agent/update", headers=enrolled_agent["headers"]).json()["manifest"]["version"] == "0.2.0"
    assert client.get("/api/v1/agent/update/package", headers=enrolled_agent["headers"]).status_code == 404


# ------------------------------------------------------------------ 57 vulns + 53 risk
def test_inventory_vuln_scan_and_risk(client, admin_token, enrolled_agent, app) -> None:  # type: ignore[no-untyped-def]
    items = [{"name": "openssl", "version": "3.0.2-0ubuntu1", "vendor": "", "ecosystem": "Ubuntu:22.04:LTS"},
             {"name": "Notepad++", "version": "8.1", "vendor": "x", "ecosystem": "windows"}]
    _post(client, enrolled_agent, [_event("system.software_inventory", "system", {"snapshot_id": "s1", "chunk": 0, "chunks": 1, "items": items})])
    soft = client.get(f"/api/v1/endpoints/{enrolled_agent['endpoint_id']}/software", headers=auth(admin_token)).json()
    assert {s["name"] for s in soft} == {"openssl", "Notepad++"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("querybatch"):
            queries = json.loads(request.content)["queries"]
            assert [q["package"]["name"] for q in queries] == ["openssl"]  # Windows app not sent
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "USN-0001-1"}]}]})
        return httpx.Response(200, json={"id": "USN-0001-1", "summary": "OpenSSL flaw", "aliases": ["CVE-2026-0001"],
                                         "severity": [{"type": "CVSS_V3", "score": "9.8"}]})

    with app.state.session_factory() as db:
        result = vulns.scan(db, httpx.Client(transport=httpx.MockTransport(handler)))
        assert result == {"packages_checked": 1, "new_vulnerabilities": 1}
        v = db.query(Vulnerability).one()
        assert v.severity == "critical" and v.aliases == ["CVE-2026-0001"]
        assert db.query(SoftwareItem).count() == 2
    vl = client.get("/api/v1/vulnerabilities", headers=auth(admin_token)).json()
    assert vl[0]["vuln_id"] == "USN-0001-1"
    summary = client.get("/api/v1/vulnerabilities/summary", headers=auth(admin_token)).json()
    assert summary["by_severity"] == {"critical": 1} and summary["scanning_enabled"] is False

    risk = client.get("/api/v1/risk/endpoints", headers=auth(admin_token)).json()
    mine = next(r for r in risk if r["endpoint_id"] == enrolled_agent["endpoint_id"])
    assert mine["score"] > 0 and any(c["kind"] == "vulnerabilities" for c in mine["components"])


def test_user_risk_from_account_alerts(client, admin_token, enrolled_agent) -> None:  # type: ignore[no-untyped-def]
    _post(client, enrolled_agent, [_event("account.login_failed", "account", {"username": "mallory"}) for _ in range(5)])
    users = client.get("/api/v1/risk/users", headers=auth(admin_token)).json()
    assert users and users[0]["username"] == "mallory" and users[0]["score"] > 0


# ------------------------------------------------------------------ 58 sandbox
def test_sandbox_requires_provider_and_approval(client, admin_token, analyst_token, app, monkeypatch, second_admin) -> None:  # type: ignore[no-untyped-def]
    sha = "d" * 64
    assert client.post("/api/v1/sandbox/submissions", json={"sha256": sha}, headers=auth(analyst_token)).status_code == 400
    from pydantic import SecretStr

    from tecxe_api.services import sandbox as sb

    app.state.settings.virustotal_api_key = SecretStr("k")
    sub = client.post("/api/v1/sandbox/submissions", json={"sha256": sha}, headers=auth(analyst_token)).json()
    assert sub["status"] == "pending_approval"
    assert client.post(f"/api/v1/sandbox/submissions/{sub['id']}/approve", headers=auth(analyst_token)).status_code == 403
    assert client.post(f"/api/v1/sandbox/submissions/{sub['id']}/approve", headers=auth(admin_token)).json()["status"] == "approved"

    monkeypatch.setattr(sb, "_virustotal", lambda s, k, v: {"found": True, "malicious": 12, "suspicious": 0})
    with app.state.session_factory() as db:
        from tecxe_api.models import SandboxSubmission

        row = db.get(SandboxSubmission, uuid.UUID(sub["id"]))
        sb.run_lookup(db, row, app.state.settings)
        assert row.verdict == "malicious" and row.status == "completed"


def test_recurring_scheduler(app) -> None:  # type: ignore[no-untyped-def]
    from tecxe_api.services import jobs

    with app.state.session_factory() as db:
        first = jobs.schedule_recurring(db, app.state.settings)
        assert "agent.heartbeat_gap_check" in first and "vuln.scan" not in first
        assert jobs.schedule_recurring(db, app.state.settings) == []


def test_ioc_model_dedup(app) -> None:  # type: ignore[no-untyped-def]
    with app.state.session_factory() as db:
        assert upsert_iocs(db, [("domain", "x.example", "")] * 3, source="s") == (1, 1)
        assert upsert_iocs(db, [("domain", "x.example", "")], source="s") == (1, 0)
        assert db.query(Ioc).count() == 1
