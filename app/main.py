from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.db import BlackIceDB
from app.orchestrator import Orchestrator
from collectors.local_collector import LocalCollector
from config import DEFAULT_AGENTS, Settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("black_ice.main")


class ChatBody(BaseModel):
    channel: str = "group"
    text: str = Field(min_length=1, max_length=12000)


class ModeBody(BaseModel):
    mode: str


class PromptBody(BaseModel):
    content: str = Field(min_length=1, max_length=25000)


class LimitBody(BaseModel):
    context_limit: int = Field(ge=5000, le=1_000_000)


class ModelBody(BaseModel):
    model: str = Field(min_length=3, max_length=120)


class OpenRouterKeyBody(BaseModel):
    api_key: str = Field(min_length=8, max_length=300)


class IngestTokenBody(BaseModel):
    token: str = ""


class TelegramSecretBody(BaseModel):
    bot_token: str = ""
    admin_chat_id: str = ""


class BudgetBody(BaseModel):
    daily_budget_usd: float = Field(ge=0.1, le=500.0)


class NodeCreateBody(BaseModel):
    id: str = Field(min_length=2, max_length=48)
    name: str = Field(min_length=2, max_length=80)
    host: str = Field(min_length=2, max_length=120)
    role: str = "server"
    transport: str = "push_ingest"
    ssh_user: str = "root"
    ssh_port: int = 22
    ssh_key: str = ""
    services: list[str] = Field(default_factory=list)


class IngestBody(BaseModel):
    node_id: str = Field(min_length=1, max_length=64)
    items: list[dict[str, Any]] = Field(default_factory=list)
    metrics: dict[str, Any] | None = None
    services: dict[str, Any] | None = None


class LoginBody(BaseModel):
    password: str


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    if not cfg.is_loopback_host and not cfg.admin_password and not cfg.allow_insecure_no_auth:
        raise RuntimeError(
            f"Refusing to start on non-loopback host '{cfg.host}' without BLACK_ICE_ADMIN_PASSWORD. "
            "Set BLACK_ICE_ADMIN_PASSWORD or bind to 127.0.0.1."
        )
    db = BlackIceDB(cfg.db_path)
    orch = Orchestrator(db, cfg)
    collector = LocalCollector(cfg)

    # Seed nodes from nodes.json
    for n in cfg.load_nodes():
        db.upsert_node(
            node_id=str(n["id"]),
            name=str(n.get("name") or n["id"]),
            host=str(n.get("host") or n["id"]),
            role=str(n.get("role") or "node"),
            transport=str(n.get("transport") or "push_ingest"),
            status="online" if n.get("transport") == "local" else "waiting",
            metrics={},
            services={},
        )

    ws_clients: set[WebSocket] = set()
    event_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

    def _on_orch_event(ev: dict[str, Any]) -> None:
        try:
            event_queue.put_nowait(ev)
        except Exception:
            pass

    orch.subscribe(_on_orch_event)

    def _session_sig() -> str:
        key = (cfg.approval_hmac_secret or "black-ice").encode("utf-8")
        return hmac.new(key, f"admin:{cfg.admin_password}".encode("utf-8"), hashlib.sha256).hexdigest()

    def _is_authed(request: Request) -> bool:
        if not cfg.admin_password:
            return True
        cookie = request.cookies.get("bi_session") or ""
        return bool(cookie) and hmac.compare_digest(cookie, _session_sig())

    def require_auth(request: Request) -> None:
        if not _is_authed(request):
            raise HTTPException(status_code=401, detail="Authentication required")

    async def _ws_broadcaster() -> None:
        while True:
            ev = await event_queue.get()
            dead = []
            for ws in list(ws_clients):
                try:
                    await ws.send_json(ev)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                ws_clients.discard(ws)

    async def _collector_loop() -> None:
        while True:
            try:
                metrics, services, logs = await asyncio.to_thread(collector.collect_once)
                orch.ingest_logs("local-server", logs, metrics=metrics, services=services)
            except Exception as exc:
                logger.warning("Local collector error: %s", exc)
            await asyncio.sleep(max(10, cfg.collector_interval_sec))

    async def _pipeline_loop() -> None:
        while True:
            try:
                if orch.get_mode() != "paused" and cfg.openrouter_enabled:
                    await orch.process_pending_logs()
            except Exception as exc:
                logger.warning("Pipeline loop error: %s", exc)
            await asyncio.sleep(max(10, cfg.l1_interval_sec))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        t1 = asyncio.create_task(_ws_broadcaster())
        t2 = asyncio.create_task(_collector_loop())
        t3 = asyncio.create_task(_pipeline_loop())
        try:
            yield
        finally:
            for t in (t1, t2, t3):
                t.cancel()

    app = FastAPI(title="Black ICE", lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "ok": True,
            "mode": orch.get_mode(),
            "openrouter_enabled": cfg.openrouter_enabled,
        }

    @app.get("/login", response_class=HTMLResponse)
    async def login_page() -> str:
        return """<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Black ICE · Вход</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#101010;color:#f4f4f4;font:500 15px/1.5 system-ui,sans-serif}
form{background:#151515;border:1px solid #363636;border-radius:12px;padding:24px;width:min(360px,90vw)}
h1{margin:0 0 12px;font-size:20px}input{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #363636;background:#202020;color:#f4f4f4;margin:8px 0 14px}
button{width:100%;padding:10px;border-radius:8px;border:0;background:#8eb8ff;color:#0c1220;font-weight:700;cursor:pointer}</style></head>
<body><form method="post" action="/auth/login"><h1>BLACK ICE</h1><input type="password" name="password" placeholder="Пароль администратора" autofocus required><button type="submit">Войти</button></form></body></html>"""

    @app.post("/auth/login")
    async def auth_login(request: Request) -> Response:
        form = await request.form()
        pwd = str(form.get("password") or "")
        if not cfg.admin_password or hmac.compare_digest(pwd, cfg.admin_password):
            resp = RedirectResponse(url="/", status_code=303)
            resp.set_cookie("bi_session", _session_sig(), httponly=True, samesite="lax")
            return resp
        return RedirectResponse(url="/login?err=1", status_code=303)

    @app.get("/")
    async def index(request: Request) -> Response:
        if not _is_authed(request):
            return RedirectResponse(url="/login", status_code=307)
        return FileResponse(cfg.web_dir / "index.html")

    app.mount("/static", StaticFiles(directory=str(cfg.web_dir)), name="static")

    @app.get("/api/state", dependencies=[Depends(require_auth)])
    async def get_state() -> dict[str, Any]:
        prompts = {
            name: orch.get_prompt(name)
            for name in ("l1", "l2", "l3", "overseer", "compaction")
        }
        sec = orch.get_secrets_status()
        return {
            "mode": orch.get_mode(),
            "openrouter_enabled": cfg.openrouter_enabled,
            "agents": db.get_agents(),
            "budget": orch.budget.status(),
            "nodes": db.get_nodes(),
            "proposals": db.get_proposals(limit=50),
            "activity": db.get_activity(limit=120),
            "tg_outbox": db.get_tg_outbox(limit=40),
            "prompts": prompts,
            "tg_configured": sec["telegram_configured"],
            "secrets": sec,
        }

    @app.get("/api/messages", dependencies=[Depends(require_auth)])
    async def get_messages(channel: str = "group", limit: int = 180) -> dict[str, Any]:
        return {"messages": db.get_messages(channel, limit=min(limit, 500))}

    @app.post("/api/chat", dependencies=[Depends(require_auth)])
    async def post_chat(body: ChatBody) -> dict[str, Any]:
        return await asyncio.to_thread(orch.handle_owner_message, body.channel, body.text)

    @app.get("/api/logs", dependencies=[Depends(require_auth)])
    async def get_logs(limit: int = 300, node_id: str = "all") -> dict[str, Any]:
        return {"logs": db.get_recent_logs(node_id=node_id, limit=min(limit, 1000))}

    @app.post("/api/mode", dependencies=[Depends(require_auth)])
    async def post_mode(body: ModeBody) -> dict[str, Any]:
        try:
            m = orch.set_mode(body.mode)
            return {"mode": m}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/prompts/{name}", dependencies=[Depends(require_auth)])
    async def post_prompt(name: str, body: PromptBody) -> dict[str, Any]:
        if name not in {"l1", "l2", "l3", "overseer", "compaction"}:
            raise HTTPException(status_code=404, detail="Unknown prompt")
        orch.set_prompt(name, body.content)
        return {"ok": True}

    @app.post("/api/agents/{agent_id}/limit", dependencies=[Depends(require_auth)])
    async def post_limit(agent_id: str, body: LimitBody) -> dict[str, Any]:
        if agent_id not in DEFAULT_AGENTS:
            raise HTTPException(status_code=404, detail="Unknown agent")
        return {"agent": orch.update_agent_limit(agent_id, body.context_limit)}

    @app.post("/api/agents/{agent_id}/model", dependencies=[Depends(require_auth)])
    async def post_model(agent_id: str, body: ModelBody) -> dict[str, Any]:
        try:
            return {"agent": orch.update_agent_model(agent_id, body.model)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/agents/{agent_id}/compact", dependencies=[Depends(require_auth)])
    async def post_compact(agent_id: str) -> dict[str, Any]:
        if agent_id not in DEFAULT_AGENTS:
            raise HTTPException(status_code=404, detail="Unknown agent")
        res = await asyncio.to_thread(
            orch.context.compact,
            agent_id,
            triggered_by="owner",
            reason="Manual compaction",
            on_event=orch.emit,
        )
        return {"compaction": res}

    @app.post("/api/proposals/{proposal_id}/approve", dependencies=[Depends(require_auth)])
    async def owner_approve_proposal(proposal_id: str) -> dict[str, Any]:
        prop = db.get_proposal(proposal_id)
        if not prop:
            raise HTTPException(status_code=404, detail="Proposal not found")
        if prop["status"] in {"executed", "executed_dry_run"}:
            raise HTTPException(status_code=409, detail="Proposal already executed")
        if orch.get_mode() == "paused":
            raise HTTPException(status_code=409, detail="System is PAUSED")
        res = await asyncio.to_thread(orch.executor.execute_proposal, prop, orch.get_mode(), True)
        updated = db.update_proposal(proposal_id, status=res["status"], exec_output=res["output"])
        orch.emit({"type": "proposal", "proposal": updated})
        return {"proposal": updated, "exec": res}

    # ---------- Write-only Secrets & Settings API ----------
    @app.get("/api/settings/secrets", dependencies=[Depends(require_auth)])
    async def get_secrets() -> dict[str, Any]:
        return orch.get_secrets_status()

    @app.post("/api/settings/openrouter", dependencies=[Depends(require_auth)])
    async def save_openrouter_key(body: OpenRouterKeyBody) -> dict[str, Any]:
        try:
            return orch.set_openrouter_key(body.api_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.delete("/api/settings/openrouter", dependencies=[Depends(require_auth)])
    async def del_openrouter_key() -> dict[str, Any]:
        return orch.delete_openrouter_key()

    @app.post("/api/settings/ingest-token", dependencies=[Depends(require_auth)])
    async def rotate_ingest_token(body: IngestTokenBody) -> dict[str, Any]:
        token_once, status = orch.set_ingest_token(body.token)
        # Returned ONCE on creation/rotation so user can copy into remote agent
        return {"token_once": token_once, "secrets": status}

    @app.delete("/api/settings/ingest-token", dependencies=[Depends(require_auth)])
    async def del_ingest_token() -> dict[str, Any]:
        return orch.delete_ingest_token()

    @app.post("/api/settings/telegram", dependencies=[Depends(require_auth)])
    async def save_telegram(body: TelegramSecretBody) -> dict[str, Any]:
        return orch.set_telegram_secret(body.bot_token, body.admin_chat_id)

    @app.delete("/api/settings/telegram", dependencies=[Depends(require_auth)])
    async def del_telegram() -> dict[str, Any]:
        return orch.delete_telegram_secret()

    @app.post("/api/settings/budget", dependencies=[Depends(require_auth)])
    async def save_budget(body: BudgetBody) -> dict[str, Any]:
        return orch.set_daily_budget(body.daily_budget_usd)

    # ---------- Nodes Management API ----------
    @app.post("/api/nodes", dependencies=[Depends(require_auth)])
    async def create_node(body: NodeCreateBody) -> dict[str, Any]:
        nodes = cfg.load_nodes()
        if any(n.get("id") == body.id for n in nodes):
            raise HTTPException(status_code=409, detail=f"Node '{body.id}' already exists")
        rec = body.model_dump()
        nodes.append(rec)
        cfg.save_nodes(nodes)
        db.upsert_node(
            node_id=body.id,
            name=body.name,
            host=body.host,
            role=body.role,
            transport=body.transport,
            status="waiting",
            metrics={},
            services={},
        )
        orch.emit({"type": "nodes", "nodes": db.get_nodes()})
        return {"node": rec, "nodes": db.get_nodes()}

    @app.delete("/api/nodes/{node_id}", dependencies=[Depends(require_auth)])
    async def delete_node(node_id: str) -> dict[str, Any]:
        if node_id == "local-server":
            raise HTTPException(status_code=400, detail="Cannot delete local-server")
        nodes = [n for n in cfg.load_nodes() if n.get("id") != node_id]
        cfg.save_nodes(nodes)
        with db._lock:  # noqa: SLF001
            db._conn.execute("DELETE FROM nodes_status WHERE node_id=?", (node_id,))  # noqa: SLF001
            db._conn.commit()  # noqa: SLF001
        orch.emit({"type": "nodes", "nodes": db.get_nodes()})
        return {"ok": True, "nodes": db.get_nodes()}

    # ---------- External Log Agent Ingest Endpoint ----------
    @app.post("/api/v1/ingest")
    async def ingest_logs(
        body: IngestBody,
        x_ingest_token: str | None = Header(default=None, alias="X-Ingest-Token"),
    ) -> dict[str, Any]:
        if not cfg.ingest_token:
            raise HTTPException(status_code=503, detail="Ingest token is not configured")
        if not x_ingest_token or not hmac.compare_digest(x_ingest_token.strip(), cfg.ingest_token):
            raise HTTPException(status_code=401, detail="Invalid X-Ingest-Token")
        return await asyncio.to_thread(
            orch.ingest_logs,
            body.node_id,
            body.items,
            body.metrics,
            body.services,
        )

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket) -> None:
        if cfg.admin_password:
            cookie = ws.cookies.get("bi_session") or ""
            if not cookie or not hmac.compare_digest(cookie, _session_sig()):
                await ws.close(code=4401)
                return
        await ws.accept()
        ws_clients.add(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            ws_clients.discard(ws)

    return app


app = create_app()
