from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.executor import ActionExecutor, is_safe_readonly_cmd
from app.main import create_app
from config import Settings


def _make_client(tmp_path: Path) -> TestClient:
    nodes_file = tmp_path / "nodes.json"
    nodes_file.write_text('{"nodes":[{"id":"local-server","name":"Local","host":"127.0.0.1","role":"primary","transport":"local"}]}', encoding="utf-8")
    cfg = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "test.db",
        nodes_file=nodes_file,
        mode="shadow",
        openrouter_api_key="",
        ingest_token="",
        admin_password="",
    )
    app = create_app(cfg)
    return TestClient(app)


def test_write_only_openrouter_key_never_exposed(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    secret = "sk-or-v1-supersecretkey987654321"

    r0 = client.get("/api/settings/secrets")
    assert r0.status_code == 200
    assert r0.json()["openrouter_configured"] is False

    r1 = client.post("/api/settings/openrouter", json={"api_key": secret})
    assert r1.status_code == 200
    data = r1.json()
    assert data["openrouter_configured"] is True
    assert secret not in str(data)
    assert data["openrouter_mask"].endswith("4321")

    r2 = client.get("/api/state")
    assert secret not in r2.text

    r3 = client.delete("/api/settings/openrouter")
    assert r3.status_code == 200
    assert r3.json()["openrouter_configured"] is False


def test_ingest_token_rotation_and_auth(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    rot = client.post("/api/settings/ingest-token", json={"token": ""})
    assert rot.status_code == 200
    tok = rot.json()["token_once"]
    assert tok.startswith("bi_")

    # Invalid token rejected
    bad = client.post("/api/v1/ingest", json={"node_id": "web-01", "items": [{"service": "nginx", "level": "ERROR", "line": "502"}]}, headers={"X-Ingest-Token": "wrong"})
    assert bad.status_code == 401

    # Valid token accepted
    ok = client.post("/api/v1/ingest", json={"node_id": "web-01", "items": [{"service": "nginx", "level": "ERROR", "line": "502"}]}, headers={"X-Ingest-Token": tok})
    assert ok.status_code == 200
    assert ok.json()["inserted"] == 1

    # Delete disables ingest
    d = client.delete("/api/settings/ingest-token")
    assert d.status_code == 200
    dis = client.post("/api/v1/ingest", json={"node_id": "web-01", "items": []}, headers={"X-Ingest-Token": tok})
    assert dis.status_code == 503


def test_readonly_guard_and_hmac_enforcement(tmp_path: Path) -> None:
    assert is_safe_readonly_cmd("systemctl is-active nginx") is True
    assert is_safe_readonly_cmd("rm -rf /tmp/test") is False
    assert is_safe_readonly_cmd("systemctl restart nginx") is False
    assert is_safe_readonly_cmd("cat /etc/hosts > /tmp/x") is False

    cfg = Settings(data_dir=tmp_path, db_path=tmp_path / "t.db", approval_hmac_secret="test-secret")
    ex = ActionExecutor(cfg)
    prop = {"id": "P-1", "host": "local-server", "commands": ["echo hi"], "approval_hmac": "bad"}
    res = ex.execute_proposal(prop, mode="active")
    assert res["ok"] is False
    assert res["status"] == "blocked_no_overseer_hmac"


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
