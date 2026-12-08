from __future__ import annotations

import asyncio
import platform
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agent.black_ice_agent import AgentRunner
from app.db import BlackIceDB
from app.executor import ActionExecutor, build_diagnostic_argv, is_safe_readonly_cmd
from app.llm_router import LLMResult
from app.main import create_app
from app.orchestrator import Orchestrator
from app.secrets_store import EncryptedSecretsStore, SecretsStoreError
from collectors.local_collector import LocalCollector
from config import Settings


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    nodes_file = tmp_path / "nodes.json"
    if not nodes_file.exists():
        nodes_file.write_text(
            '{"nodes":[{"id":"local-server","name":"Local","host":"127.0.0.1","role":"primary","transport":"local"}]}',
            encoding="utf-8",
        )
    params: dict[str, Any] = {
        "data_dir": tmp_path,
        "db_path": tmp_path / "test.db",
        "nodes_file": nodes_file,
        "host": "127.0.0.1",
        "mode": "shadow",
        "openrouter_api_key": "",
        "ingest_token": "",
        "admin_password": "",
    }
    params.update(overrides)
    return Settings(**params)


def _make_client(tmp_path: Path, **overrides: Any) -> TestClient:
    cfg = _make_settings(tmp_path, **overrides)
    app = create_app(cfg)
    return TestClient(app)


def test_write_only_openrouter_key_never_exposed_and_encrypted(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    client = TestClient(create_app(cfg))
    secret = "sk-or-v1-supersecretkey987654321"

    r0 = client.get("/api/settings/secrets")
    assert r0.status_code == 200
    assert r0.json()["openrouter_configured"] is False
    assert r0.json()["secrets_encrypted"] is True

    r1 = client.post("/api/settings/openrouter", json={"api_key": secret})
    assert r1.status_code == 200
    data = r1.json()
    assert data["openrouter_configured"] is True
    assert secret not in str(data)
    assert data["openrouter_mask"].endswith("4321")

    r2 = client.get("/api/state")
    assert secret not in r2.text

    # Secret must NOT appear in plaintext in SQLite or secrets.enc
    assert secret.encode("utf-8") not in (tmp_path / "test.db").read_bytes()
    enc_file = tmp_path / "secrets.enc"
    assert enc_file.exists()
    assert secret.encode("utf-8") not in enc_file.read_bytes()

    # Survives restart via encrypted store
    cfg2 = _make_settings(tmp_path)
    db2 = BlackIceDB(cfg2.db_path)
    orch2 = Orchestrator(db2, cfg2)
    assert cfg2.openrouter_api_key == secret
    db2.close()

    r3 = client.delete("/api/settings/openrouter")
    assert r3.status_code == 200
    assert r3.json()["openrouter_configured"] is False


def test_password_login_form_and_network_auth_guard(tmp_path: Path) -> None:
    # Non-loopback host without password must be rejected (fail-closed)
    with pytest.raises(RuntimeError, match="Refusing to start"):
        create_app(_make_settings(tmp_path, host="0.0.0.0", admin_password=""))

    # Password login via HTML form (verifies python-multipart + session cookie)
    client = _make_client(tmp_path, host="0.0.0.0", admin_password="strong-pass-123")
    assert client.get("/api/state").status_code == 401
    assert client.get("/", follow_redirects=False).status_code == 307

    bad = client.post("/auth/login", data={"password": "wrong"}, follow_redirects=False)
    assert bad.status_code == 303
    assert "/login?err=1" in bad.headers["location"]
    assert client.get("/api/state").status_code == 401

    ok = client.post("/auth/login", data={"password": "strong-pass-123"}, follow_redirects=False)
    assert ok.status_code == 303
    assert ok.headers["location"] == "/"
    assert "bi_session" in ok.cookies
    assert client.get("/api/state").status_code == 200


def test_ingest_token_rotation_and_auth(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    rot = client.post("/api/settings/ingest-token", json={"token": ""})
    assert rot.status_code == 200
    tok = rot.json()["token_once"]
    assert tok.startswith("bi_")

    bad = client.post(
        "/api/v1/ingest",
        json={"node_id": "web-01", "items": [{"service": "nginx", "level": "ERROR", "line": "502"}]},
        headers={"X-Ingest-Token": "wrong"},
    )
    assert bad.status_code == 401

    ok = client.post(
        "/api/v1/ingest",
        json={"node_id": "web-01", "items": [{"service": "nginx", "level": "ERROR", "line": "502"}]},
        headers={"X-Ingest-Token": tok},
    )
    assert ok.status_code == 200
    assert ok.json()["inserted"] == 1

    d = client.delete("/api/settings/ingest-token")
    assert d.status_code == 200
    dis = client.post(
        "/api/v1/ingest",
        json={"node_id": "web-01", "items": []},
        headers={"X-Ingest-Token": tok},
    )
    assert dis.status_code == 503


def test_readonly_structured_diagnostics_and_hmac(tmp_path: Path) -> None:
    assert is_safe_readonly_cmd("systemctl is-active nginx") is True
    assert is_safe_readonly_cmd("rm -rf /tmp/test") is False
    assert is_safe_readonly_cmd("systemctl restart nginx") is False
    assert is_safe_readonly_cmd("cat /etc/hosts > /tmp/x") is False
    assert is_safe_readonly_cmd("uptime; id") is False

    argv, err = build_diagnostic_argv("service_status", {"service": "nginx"})
    assert err is None and argv == ["systemctl", "is-active", "nginx"]
    argv_bad, err_bad = build_diagnostic_argv("service_status", {"service": "nginx; rm -rf /"})
    assert argv_bad is None and err_bad is not None

    cfg = _make_settings(tmp_path, approval_hmac_secret="test-secret")
    ex = ActionExecutor(cfg)

    # Arbitrary shell blocked by default
    blocked = ex.run_read_tool({"name": "run_readonly", "node": "local-server", "target": "cat /etc/passwd"})
    assert "[BLOCKED_READONLY]" in blocked

    # Reading sensitive files blocked
    blocked_env = ex.run_read_tool({"name": "read_file", "node": "local-server", "target": "/app/.env"})
    assert "[BLOCKED_READONLY]" in blocked_env

    # Structured diagnostic op works
    disk_out = ex.run_read_tool({"name": "run_readonly", "node": "local-server", "op": "disk_usage"})
    assert "[BLOCKED_READONLY]" not in disk_out

    # Mutating plan requires valid HMAC
    prop = {"id": "P-1", "host": "local-server", "commands": ["echo hi"], "approval_hmac": "bad"}
    res = ex.execute_proposal(prop, mode="active")
    assert res["ok"] is False
    assert res["status"] == "blocked_no_overseer_hmac"


def test_quiet_audit_and_l2_failure_retry_and_l3_redaction(tmp_path: Path) -> None:
    cfg = _make_settings(
        tmp_path,
        mode="shadow",
        openrouter_api_key="sk-or-test-key-123456",
        l2_quiet_audit_cycles=1,
    )
    db = BlackIceDB(cfg.db_path)
    orch = Orchestrator(db, cfg)
    orch._retry_backoff_sec = 0  # Immediate retry for deterministic test

    captured_payloads: list[tuple[str, dict[str, Any]]] = []
    l2_should_fail = {"value": False}

    def _llm(aid: str, parsed: dict[str, Any]) -> LLMResult:
        return LLMResult(
            agent_id=aid,
            model="test/mock",
            raw_text="{}",
            parsed=parsed,
            prompt_tokens=10,
            completion_tokens=10,
        )

    def fake_invoke(agent_id: str, user_payload: dict[str, Any], channel_for_history: str = "group") -> LLMResult | None:
        captured_payloads.append((agent_id, user_payload))
        if agent_id == "L1":
            return _llm("L1", {"action": "escalate", "to": "L2", "severity": "high", "summary": "DB error"})
        if agent_id == "L2":
            if user_payload.get("quiet_audit"):
                return _llm("L2", {"action": "silent"})
            if l2_should_fail["value"]:
                return None
            return _llm(
                "L2",
                {"verdict": "escalate_l3", "message": "Escalate", "root_cause": "timeout"},
            )
        if agent_id == "L3":
            return _llm("L3", {"message": "Checked safely", "read_tools": []})
        return None

    orch._invoke_agent = fake_invoke  # type: ignore[method-assign]

    # 1) Quiet audit uses l2_quiet_audit_cycles without AttributeError
    orch.ingest_logs("local-server", [{"service": "app", "level": "INFO", "line": "heartbeat ok"}])
    q_res = asyncio.run(orch.process_pending_logs())
    assert q_res["quiet"] is True
    assert any(aid == "L2" and payload.get("quiet_audit") for aid, payload in captured_payloads)

    # 2) Simulate L2 failure on critical event -> event stays unprocessed for retry
    captured_payloads.clear()
    l2_should_fail["value"] = True
    orch.ingest_logs(
        "local-server",
        [{"service": "api", "level": "ERROR", "line": "CRITICAL connection refused token=sk-secret-9999999999 from 10.20.30.40"}],
    )
    r_fail = asyncio.run(orch.process_pending_logs())
    assert r_fail["halted"] == "l2_retry"
    pending_after_fail = db.fetch_unprocessed_logs(limit=10)
    assert len(pending_after_fail) == 1
    assert pending_after_fail[0]["stage"] == "l2_retry"
    assert pending_after_fail[0]["attempts"] == 1

    # 3) L2 recovers -> event is re-processed and L3 receives redacted logs by default
    l2_should_fail["value"] = False
    r_ok = asyncio.run(orch.process_pending_logs())
    assert r_ok["processed"] == 1
    assert r_ok["l3"] == "chat_only"
    assert db.fetch_unprocessed_logs(limit=10) == []

    l3_calls = [p for aid, p in captured_payloads if aid == "L3"]
    assert len(l3_calls) == 1
    assert "raw_logs" not in l3_calls[0]
    assert "sk-secret-9999999999" not in str(l3_calls[0])
    db.close()


def test_agent_disk_spool_and_offset_recovery(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text("ERROR first outage line\n", encoding="utf-8")
    state_dir = tmp_path / "agent_state"

    delivered_batches: list[list[str]] = []
    server_online = {"value": False}

    def fake_push(server_url: str, token: str, payload: dict[str, Any]) -> bool:
        if not server_online["value"]:
            return False
        if payload.get("items"):
            delivered_batches.append([it["line"] for it in payload["items"]])
        return True

    cfg = {
        "server_url": "http://127.0.0.1:8787",
        "ingest_token": "bi_test",
        "node_id": "node-1",
        "services": [],
        "log_files": {"app": str(log_file)},
    }

    # Outage during first run -> stored in SQLite disk spool, offset persisted
    r1 = AgentRunner(cfg, state_dir=state_dir, from_beginning=True, push_fn=fake_push)
    res1 = r1.run_once()
    assert res1["delivered"] is False
    assert res1["spooled_remaining"] == 1
    r1.close()

    # New log line written while agent is stopped
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write("ERROR written while agent down\n")

    # Restart agent -> resumes from saved offset and recovers spooled + new lines when server returns
    server_online["value"] = True
    r2 = AgentRunner(cfg, state_dir=state_dir, from_beginning=False, push_fn=fake_push)
    res2 = r2.run_once()
    assert res2["delivered"] is True
    assert res2["spooled_remaining"] == 0
    r2.close()

    all_delivered = [ln for batch in delivered_batches for ln in batch]
    assert all_delivered == ["ERROR first outage line", "ERROR written while agent down"]


def test_local_collector_metrics_cross_platform(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    collector = LocalCollector(cfg)
    metrics = collector.collect_metrics()
    assert "disk_pct" in metrics
    assert "cpu_count" in metrics
    if platform.system().lower() == "windows":
        assert "mem_pct" in metrics
        assert "uptime_sec" in metrics


def test_nodes_crud_and_model_switch(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    cr = client.post("/api/nodes", json={"id": "web-01", "name": "Web 01", "host": "10.0.0.5"})
    assert cr.status_code == 200
    assert any(n["node_id"] == "web-01" for n in cr.json()["nodes"])

    ms = client.post("/api/agents/L2/model", json={"model": "qwen/qwen3.7-flash"})
    assert ms.status_code == 200
    assert ms.json()["agent"]["model"] == "qwen/qwen3.7-flash"

    dl = client.delete("/api/nodes/web-01")
    assert dl.status_code == 200
    assert not any(n["node_id"] == "web-01" for n in dl.json()["nodes"])


def test_l3_failure_retry_not_suppressed_by_cooldown(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, mode="shadow", openrouter_api_key="sk-or-test-123456")
    db = BlackIceDB(cfg.db_path)
    orch = Orchestrator(db, cfg)
    orch._retry_backoff_sec = 0

    l3_state = {"fail": True, "calls": 0}

    def _llm(aid: str, parsed: dict[str, Any]) -> LLMResult:
        return LLMResult(
            agent_id=aid,
            model="test/mock",
            raw_text="{}",
            parsed=parsed,
            prompt_tokens=10,
            completion_tokens=10,
        )

    def fake_invoke(agent_id: str, user_payload: dict[str, Any], channel_for_history: str = "group") -> LLMResult | None:
        if agent_id == "L1":
            return _llm("L1", {"action": "escalate", "to": "L2", "severity": "high", "summary": "API down"})
        if agent_id == "L2":
            return _llm("L2", {"verdict": "escalate_l3", "message": "Escalate", "root_cause": "crash"})
        if agent_id == "L3":
            l3_state["calls"] += 1
            if l3_state["fail"]:
                return None
            return _llm("L3", {"message": "Fixed after retry", "read_tools": []})
        return None

    orch._invoke_agent = fake_invoke  # type: ignore[method-assign]

    # 1) First attempt fails at L3 -> queued for retry, cooldown NOT armed
    orch.ingest_logs("local-server", [{"service": "api", "level": "ERROR", "line": "CRITICAL api crash"}])
    r1 = asyncio.run(orch.process_pending_logs())
    assert r1["halted"] == "l3_retry"
    assert l3_state["calls"] == 1
    assert len(db.fetch_unprocessed_logs(limit=10)) == 1

    # 2) L3 recovers -> retry is NOT dropped by 15-min cooldown and actually invokes L3
    l3_state["fail"] = False
    r2 = asyncio.run(orch.process_pending_logs())
    assert r2["processed"] == 1
    assert r2["l3"] == "chat_only"
    assert l3_state["calls"] == 2
    assert db.fetch_unprocessed_logs(limit=10) == []

    # 3) A brand-new duplicate incident with the SAME signature IS deduplicated
    orch.ingest_logs("local-server", [{"service": "api", "level": "ERROR", "line": "CRITICAL api crash"}])
    r3 = asyncio.run(orch.process_pending_logs())
    assert r3["l3"] == "dedup"
    assert r3["suppressed_count"] == 1
    assert l3_state["calls"] == 2

    # 4) A DIFFERENT error in the SAME service passes through to L3 immediately (no service-wide blind cooldown)
    orch.ingest_logs("local-server", [{"service": "api", "level": "ERROR", "line": "CRITICAL sqlite database locked"}])
    r4 = asyncio.run(orch.process_pending_logs())
    assert r4["l3"] == "chat_only"
    assert l3_state["calls"] == 3

    # 5) Volume spike (3x+ errors) on the same signature breaks through dedup and wakes L3
    orch.ingest_logs(
        "local-server",
        [
            {"service": "api", "level": "ERROR", "line": "CRITICAL api crash"},
            {"service": "api", "level": "ERROR", "line": "CRITICAL api crash"},
            {"service": "api", "level": "ERROR", "line": "CRITICAL api crash"},
        ],
    )
    r5 = asyncio.run(orch.process_pending_logs())
    assert r5["l3"] == "chat_only"
    assert l3_state["calls"] == 4
    db.close()


def test_wrong_master_key_fails_closed_without_overwriting_secrets(tmp_path: Path) -> None:
    sf = tmp_path / "secrets.enc"
    store_ok = EncryptedSecretsStore(sf, master_key="correct-master-key")
    store_ok.set("openrouter_api_key", "sk-or-v1-keep-me-safe")
    original_bytes = sf.read_bytes()

    # Opening with wrong master key must raise SecretsStoreError and NOT overwrite secrets.enc
    with pytest.raises(SecretsStoreError):
        EncryptedSecretsStore(sf, master_key="wrong-master-key")

    assert sf.read_bytes() == original_bytes

    # Re-opening with the correct key recovers the intact secret
    store_recovered = EncryptedSecretsStore(sf, master_key="correct-master-key")
    assert store_recovered.get("openrouter_api_key") == "sk-or-v1-keep-me-safe"
