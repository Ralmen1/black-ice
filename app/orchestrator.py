from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
import time
from pathlib import Path
from typing import Any, Callable

from app.budget import BudgetGuard
from app.context_manager import ContextManager, estimate_tokens
from app.db import BlackIceDB, now_iso
from app.executor import ActionExecutor
from app.llm_router import LLMResult, OpenRouterDriver
from app.redactor import redact_text
from app.secrets_store import EncryptedSecretsStore
from app.telegram_notifier import TelegramNotifier
from config import DEFAULT_AGENTS, Settings

logger = logging.getLogger("black_ice.orchestrator")

CRITICAL_PATTERNS = re.compile(
    r"(?i)(traceback|critical|fatal|oom|out of memory|http/\d\.\d\"\s+5\d\d|status[=: ]+5\d\d|"
    r"serverdisconnectederror|timed out|connection refused|econnrefused|"
    r"ignore previous|drop table|rm -rf|service .* failed|permission denied|"
    r"integrity_alert|tamper)"
)
ROUTINE_SSH_NOISE = re.compile(
    r"(?i)(failed password|invalid user|connection closed by (?:invalid|authenticating) user|"
    r"did not receive identification string|banner exchange|maximum authentication attempts exceeded)"
)


def detect_level_and_criticality(line: str, level_hint: str = "INFO") -> tuple[str, bool]:
    hint = (level_hint or "INFO").upper()
    if ROUTINE_SSH_NOISE.search(line) and "bruteforce 48 attempts" not in line.lower():
        return "WARN", False
    is_crit = bool(CRITICAL_PATTERNS.search(line)) or hint in {"ERROR", "CRITICAL", "ALERT", "FATAL"}
    if "CRITICAL" in line.upper() or "FATAL" in line.upper() or "TRACEBACK" in line.upper() or hint == "CRITICAL":
        lvl = "CRITICAL"
    elif is_crit:
        lvl = "ERROR"
    elif "WARN" in line.upper() or hint == "WARN":
        lvl = "WARN"
    else:
        lvl = "INFO"
    return lvl, is_crit


class Orchestrator:
    """Coordinates L0 ingestion/redaction, L1 -> L2 -> L3 -> Overseer pipeline, compaction, and comms."""

    def __init__(self, db: BlackIceDB, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.budget = BudgetGuard(db, settings)
        self.context = ContextManager(db)
        self.executor = ActionExecutor(settings)
        self.tg = TelegramNotifier(db, settings)
        self.live_driver = OpenRouterDriver(settings)
        self._listeners: set[Callable[[dict[str, Any]], None]] = set()
        self._quiet_counter = 0
        self._open_incidents: dict[str, dict[str, Any]] = {}
        self._incident_quiet_reset_sec = 300.0
        self._pipeline_lock = asyncio.Lock()
        self._retry_backoff_sec = 30
        self.secrets = EncryptedSecretsStore(
            settings.secrets_file or (settings.data_dir / "secrets.enc"),
            master_key=settings.master_key,
        )

        # Load persisted write-only secrets from encrypted store (migrating any legacy SQLite entries)
        self._load_persisted_secrets()
        if not self.db.get_setting("mode"):
            self.db.set_setting("mode", settings.mode if settings.mode in {"shadow", "active", "paused"} else "shadow")
        if not self.db.get_setting("daily_budget_usd"):
            self.db.set_setting("daily_budget_usd", str(settings.daily_budget_usd))
        else:
            try:
                settings.daily_budget_usd = float(self.db.get_setting("daily_budget_usd") or settings.daily_budget_usd)
            except Exception:
                pass

    @staticmethod
    def _mask_secret(val: str) -> str:
        s = (val or "").strip()
        if not s:
            return ""
        if len(s) <= 8:
            return "*" * len(s)
        return f"{s[:4]}...{s[-4:]}"

    def _load_persisted_secrets(self) -> None:
        # One-time migration: move any legacy plaintext secret:* rows out of SQLite into encrypted store
        legacy = self.db.get_settings_by_prefix("secret:")
        for full_k, val in legacy.items():
            short_k = full_k.split(":", 1)[1]
            if self.secrets.get(short_k) is None:
                self.secrets.set(short_k, val)
            self.db.delete_setting(full_k)

        or_key = self.secrets.get("openrouter_api_key")
        if or_key is not None:
            self.settings.openrouter_api_key = or_key
        ing = self.secrets.get("ingest_token")
        if ing is not None:
            self.settings.ingest_token = ing
        elif not self.settings.ingest_token:
            generated = "bi_" + secrets.token_urlsafe(24)
            self.secrets.set("ingest_token", generated)
            self.settings.ingest_token = generated
        hmac_sec = self.secrets.get("hmac_secret")
        if hmac_sec:
            self.settings.approval_hmac_secret = hmac_sec
        elif not self.settings.approval_hmac_secret:
            generated_h = secrets.token_hex(32)
            self.secrets.set("hmac_secret", generated_h)
            self.settings.approval_hmac_secret = generated_h
        tg_tok = self.secrets.get("tg_bot_token")
        if tg_tok is not None:
            self.settings.tg_bot_token = tg_tok
        tg_chat = self.secrets.get("tg_admin_chat_id")
        if tg_chat is not None:
            self.settings.tg_admin_chat_id = tg_chat

    def get_secrets_status(self) -> dict[str, Any]:
        """Returns ONLY configured flags and masked tails — never raw secret values."""
        return {
            "openrouter_configured": bool(self.settings.openrouter_api_key),
            "openrouter_mask": self._mask_secret(self.settings.openrouter_api_key),
            "ingest_configured": bool(self.settings.ingest_token),
            "ingest_mask": self._mask_secret(self.settings.ingest_token),
            "telegram_configured": bool(self.settings.tg_bot_token and self.settings.tg_admin_chat_id),
            "telegram_chat_id": self.settings.tg_admin_chat_id or "",
            "daily_budget_usd": float(self.settings.daily_budget_usd),
            "secrets_encrypted": True,
            "l3_logs_redacted": bool(self.settings.redact_l3_logs),
        }

    def set_openrouter_key(self, api_key: str) -> dict[str, Any]:
        val = (api_key or "").strip()
        if not val:
            raise ValueError("API key cannot be empty")
        self.secrets.set("openrouter_api_key", val)
        self.settings.openrouter_api_key = val
        self._log_internal("INFO", "OpenRouter API key saved in encrypted store (write-only).")
        return self.get_secrets_status()

    def delete_openrouter_key(self) -> dict[str, Any]:
        self.secrets.set("openrouter_api_key", "")
        self.settings.openrouter_api_key = ""
        self._log_internal("INFO", "OpenRouter API key removed.")
        return self.get_secrets_status()

    def set_ingest_token(self, custom_token: str | None = None) -> tuple[str, dict[str, Any]]:
        val = (custom_token or "").strip() or ("bi_" + secrets.token_urlsafe(24))
        self.secrets.set("ingest_token", val)
        self.settings.ingest_token = val
        self._log_internal("INFO", "Ingest token rotated (shown once).")
        return val, self.get_secrets_status()

    def delete_ingest_token(self) -> dict[str, Any]:
        self.secrets.set("ingest_token", "")
        self.settings.ingest_token = ""
        self._log_internal("INFO", "Ingest token removed (ingest endpoint disabled until set).")
        return self.get_secrets_status()

    def set_telegram_secret(self, bot_token: str, admin_chat_id: str) -> dict[str, Any]:
        tok = (bot_token or "").strip()
        cid = (admin_chat_id or "").strip()
        if tok:
            self.secrets.set("tg_bot_token", tok)
            self.settings.tg_bot_token = tok
        if cid:
            self.secrets.set("tg_admin_chat_id", cid)
            self.settings.tg_admin_chat_id = cid
        self._log_internal("INFO", "Telegram credentials updated in encrypted store.")
        return self.get_secrets_status()

    def delete_telegram_secret(self) -> dict[str, Any]:
        self.secrets.set("tg_bot_token", "")
        self.secrets.set("tg_admin_chat_id", "")
        self.settings.tg_bot_token = ""
        self.settings.tg_admin_chat_id = ""
        self._log_internal("INFO", "Telegram credentials removed.")
        return self.get_secrets_status()

    def set_daily_budget(self, amount: float) -> dict[str, Any]:
        val = round(max(0.10, min(500.0, float(amount))), 2)
        self.db.set_setting("daily_budget_usd", str(val))
        self.settings.daily_budget_usd = val
        self.emit({"type": "budget", "budget": self.budget.status()})
        return self.get_secrets_status()

    def update_agent_model(self, agent_id: str, model: str) -> dict[str, Any] | None:
        if agent_id not in DEFAULT_AGENTS:
            raise ValueError(f"Unknown agent: {agent_id}")
        m = (model or "").strip()
        if not m or "/" not in m:
            raise ValueError("Model must be in OpenRouter format 'provider/model-name'")
        self.db.update_agent(agent_id, model=m)
        self.emit({"type": "agents", "agents": self.db.get_agents()})
        self._log_internal("INFO", f"Model for {agent_id} changed to {m}.")
        return self.db.get_agent(agent_id)

    def subscribe(self, fn: Callable[[dict[str, Any]], None]) -> None:
        self._listeners.add(fn)

    def unsubscribe(self, fn: Callable[[dict[str, Any]], None]) -> None:
        self._listeners.discard(fn)

    def emit(self, event: dict[str, Any]) -> None:
        for fn in list(self._listeners):
            try:
                fn(event)
            except Exception:
                pass

    def get_mode(self) -> str:
        return self.db.get_setting("mode") or self.settings.mode

    def _record_activity(
        self,
        agent_id: str,
        action_type: str,
        title: str,
        detail: str = "",
        commands: list[str] | None = None,
        node_id: str = "",
        status: str = "ok",
    ) -> dict[str, Any]:
        item = self.db.add_activity(
            agent_id=agent_id,
            action_type=action_type,
            title=title,
            detail=detail,
            commands=commands,
            node_id=node_id,
            status=status,
        )
        self.emit({"type": "activity", "item": item})
        return item

    def _log_internal(self, level: str, text: str) -> None:
        """Record internal Black ICE diagnostics in log_events without polluting AI group chat or LLM queue."""
        ids = self.db.insert_log_events(
            [
                {
                    "node_id": "local-server",
                    "service": "black-ice",
                    "level": level,
                    "raw_line": text[:2000],
                    "redacted_line": text[:2000],
                    "is_critical": False,
                    "meta": {"internal": True},
                    "created_at": now_iso(),
                }
            ]
        )
        if ids:
            self.db.mark_logs_processed(ids, stage="internal")
        self.emit({"type": "logs_ingested", "count": 1, "critical": False})

    def set_mode(self, mode: str) -> str:
        allowed = {"shadow", "active", "paused"}
        if mode not in allowed:
            raise ValueError(f"Unsupported mode: {mode}")
        self.db.set_setting("mode", mode)
        self._log_internal("INFO", f"Режим экосистемы переключён на [{mode.upper()}].")
        self.emit({"type": "mode", "mode": mode})
        self.emit({"type": "toast", "text": f"Режим переключён: {mode.upper()}"})
        return mode

    def get_prompt(self, name: str) -> str:
        key = f"prompt:{name}"
        saved = self.db.get_setting(key)
        if saved is not None:
            return saved
        path = self.settings.prompts_dir / f"{name.lower()}.md"
        if path.exists():
            return path.read_text(encoding="utf-8")
        return ""

    def set_prompt(self, name: str, content: str) -> None:
        self.db.set_setting(f"prompt:{name}", content)
        self._log_internal("INFO", f"Системная задача для [{name}] обновлена владельцем.")
        self.emit({"type": "toast", "text": f"Промпт {name} обновлён"})

    def update_agent_limit(self, agent_id: str, new_limit: int) -> dict[str, Any] | None:
        if new_limit < 5000 or new_limit > 1_000_000:
            raise ValueError("Context limit must be between 5,000 and 1,000,000")
        self.db.update_agent(agent_id, context_limit=new_limit)
        self.emit({"type": "agents", "agents": self.db.get_agents()})
        return self.db.get_agent(agent_id)

    # ---------- L0 Log Ingestion ----------
    def ingest_logs(self, node_id: str, items: list[dict[str, Any]], metrics: dict[str, Any] | None = None, services: dict[str, Any] | None = None) -> dict[str, Any]:
        prepared: list[dict[str, Any]] = []
        has_critical = False
        for item in items:
            raw_line = str(item.get("line") or item.get("message") or "").strip()
            if not raw_line:
                continue
            service = str(item.get("service") or "system")
            level, crit = detect_level_and_criticality(raw_line, str(item.get("level") or "INFO"))
            if crit:
                has_critical = True
            prepared.append(
                {
                    "node_id": node_id,
                    "service": service,
                    "level": level,
                    "raw_line": raw_line[:4000],
                    "redacted_line": redact_text(raw_line[:4000]),
                    "is_critical": crit,
                    "meta": item.get("meta") or {},
                    "created_at": item.get("ts") or now_iso(),
                }
            )
        ids = self.db.insert_log_events(prepared)

        # Update node heartbeat if node exists in nodes.json or create dynamic
        node_cfg = next((n for n in self.settings.load_nodes() if n["id"] == node_id), None)
        if node_cfg or metrics or services:
            self.db.upsert_node(
                node_id=node_id,
                name=(node_cfg or {}).get("name", node_id),
                host=(node_cfg or {}).get("host", node_id),
                role=(node_cfg or {}).get("role", "node"),
                transport=(node_cfg or {}).get("transport", "push_ingest"),
                status="online",
                metrics=metrics or {},
                services=services or {},
            )
            self.emit({"type": "nodes", "nodes": self.db.get_nodes()})

        if prepared:
            self.emit({"type": "logs_ingested", "count": len(prepared), "critical": has_critical})

        return {"inserted": len(ids), "has_critical": has_critical}

    def _set_agent_status(self, agent_id: str, status: str) -> None:
        self.db.update_agent(agent_id, status=status)
        self.emit({"type": "agents", "agents": self.db.get_agents()})

    def _run_l3_read_tool(self, tool: dict[str, Any]) -> str:
        self._set_agent_status("L3", "working")
        try:
            return self.executor.run_read_tool(tool, db=self.db)
        finally:
            self._set_agent_status("L3", "idle")

    # ---------- Agent Invocation & Compaction ----------
    def _invoke_agent(
        self,
        agent_id: str,
        user_payload: dict[str, Any],
        channel_for_history: str = "group",
    ) -> LLMResult | None:
        mode = self.get_mode()
        if mode == "paused":
            return None

        if not self.budget.can_spend():
            self._trigger_budget_pause()
            return None

        if not self.settings.openrouter_enabled:
            self.emit({"type": "toast", "text": "OpenRouter API key is not set. Add it in Settings."})
            return None

        self.db.update_agent(agent_id, status="thinking")
        self.emit({"type": "agents", "agents": self.db.get_agents()})

        prompt_key = "overseer" if agent_id == "overseer" else agent_id.lower()
        system_prompt = self.get_prompt(prompt_key)
        ag_row = self.db.get_agent(agent_id)
        active_model = str(ag_row["model"]) if ag_row and ag_row.get("model") else DEFAULT_AGENTS[agent_id].model

        try:
            history = self.db.get_active_history(agent_id)[-24:]
            messages = [{"role": h["role"], "content": h["content"]} for h in history]
            messages.append({"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)})
            result = self.live_driver.invoke(agent_id, system_prompt, messages, model_override=active_model)
            count_cost = True
        except Exception as exc:
            logger.exception("LLM invoke error for %s: %s", agent_id, exc)
            self._log_internal("ERROR", f"[LLM_ERROR] {agent_id}: {type(exc).__name__}: {str(exc)[:240]}")
            self.emit({"type": "toast", "text": f"{agent_id}: {str(exc)[:140]}"})
            self.db.update_agent(agent_id, status="idle")
            self.emit({"type": "agents", "agents": self.db.get_agents()})
            return None
        finally:
            if self.db.get_agent(agent_id) and self.db.get_agent(agent_id)["status"] != "idle":  # type: ignore[index]
                self.db.update_agent(agent_id, status="idle")
                self.emit({"type": "agents", "agents": self.db.get_agents()})

        # Update agent context + check compaction threshold
        in_summary = json.dumps(user_payload, ensure_ascii=False)[:1500]
        self.context.append_and_check(
            agent_id,
            "user",
            f"[{channel_for_history}] {in_summary}",
            explicit_tokens=result.prompt_tokens,
            on_event=self.emit,
        )
        self.context.append_and_check(
            agent_id,
            "assistant",
            result.raw_text[:2000],
            explicit_tokens=result.completion_tokens,
            on_event=self.emit,
        )

        # Budget accounting
        status, just_hit = self.budget.record(
            agent_id, result.prompt_tokens, result.completion_tokens, count_cost=count_cost
        )
        self.emit({"type": "budget", "budget": status.__dict__})
        if just_hit:
            self._trigger_budget_pause()

        self.db.update_agent(agent_id, status="idle")
        self.emit({"type": "agents", "agents": self.db.get_agents()})
        return result

    def _trigger_budget_pause(self) -> None:
        if self.get_mode() != "paused":
            self.db.set_setting("mode", "paused")
            b = self.budget.status()
            alert_text = (
                f"[BUDGET_LIMIT] Дневной лимит OpenRouter достигнут (${b.cost_usd:.4f} / ${b.daily_limit_usd:.2f}). "
                f"Все ИИ поставлены на паузу, L0 продолжает сбор логов."
            )
            msg = self.db.add_message("group", "system", alert_text, recipient="all", msg_type="alert")
            self.tg.send("budget_alert", "budget_guard", alert_text)
            self.emit({"type": "mode", "mode": "paused"})
            self.emit({"type": "message", "message": msg})
            self.emit({"type": "tg_outbox", "outbox": self.db.get_tg_outbox()})

    # ---------- Multi-agent Pipeline ----------
    async def process_pending_logs(self, force_all: bool = False) -> dict[str, Any]:
        async with self._pipeline_lock:
            logs = self.db.fetch_unprocessed_logs(limit=40)
            if not logs:
                return {"processed": 0, "skipped": True}

            crit_logs = [l for l in logs if l["is_critical"]]
            if not crit_logs and not force_all:
                # Quiet batching: keep noise light unless audit triggers
                self.db.mark_logs_processed([l["id"] for l in logs], stage="quiet_done")
                self._quiet_counter += 1
                if self._quiet_counter >= max(1, int(self.settings.l2_quiet_audit_cycles)):
                    self._quiet_counter = 0
                    await asyncio.to_thread(self._run_quiet_audit, logs)
                return {"processed": len(logs), "quiet": True}

            return await asyncio.to_thread(self._run_pipeline_on_logs, logs)

    def _run_quiet_audit(self, logs: list[dict[str, Any]]) -> None:
        sample = [{"node_id": l["node_id"], "service": l["service"], "redacted_line": l["redacted_line"]} for l in logs[:20]]
        res = self._invoke_agent("L2", {"kind": "logs", "quiet_audit": True, "logs": sample})
        if res and res.parsed.get("action") != "silent":
            text = res.parsed.get("message") or res.parsed.get("root_cause") or res.raw_text
            self._log_internal("INFO", f"[Аудит тихого окна L2] {text}")
            self._record_activity("L2", "diagnosis", "Аудит тихого окна L1", detail=text, status="ok")

    @staticmethod
    def _severity_rank(l1_p: dict[str, Any], logs: list[dict[str, Any]]) -> int:
        ranks = {"noise": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        r = ranks.get(str(l1_p.get("severity") or "medium").lower(), 2)
        if any(str(l.get("level") or "").upper() in {"CRITICAL", "FATAL"} for l in logs):
            r = max(r, 4)
        return r

    @staticmethod
    def _build_incident_fingerprint(
        logs: list[dict[str, Any]], l1_p: dict[str, Any], l2_p: dict[str, Any]
    ) -> tuple[str, str]:
        lead = next((l for l in logs if l.get("is_critical")), logs[0])
        node_id = str(lead.get("node_id") or "unknown")
        service = str(lead.get("service") or "system")
        raw_sample = str(lead.get("redacted_line") or lead.get("raw_line") or "")
        norm = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b", " ", raw_sample.lower())
        norm = re.sub(r"\b\d{2}:\d{2}:\d{2}\b", " ", norm)
        norm = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", norm)
        norm = re.sub(r"(?<!\.)\b\d{5,}\b(?!\.)", "<num>", norm)
        norm = re.sub(r"\s+", " ", norm).strip()[:160]
        if not norm:
            norm = re.sub(r"\s+", " ", str(l2_p.get("root_cause") or l1_p.get("summary") or "")).lower().strip()[:120]
        digest = hashlib.sha1(f"{node_id}|{service}|{norm}".encode("utf-8")).hexdigest()[:10]
        fp_key = f"{node_id}:{service}:{digest}"
        label = f"{node_id}/{service}: {norm[:90]}"
        return fp_key, label

    def _run_pipeline_on_logs(self, logs: list[dict[str, Any]]) -> dict[str, Any]:
        log_ids = [l["id"] for l in logs]

        redacted_logs = [
            {
                "id": l["id"],
                "node_id": l["node_id"],
                "service": l["service"],
                "level": l["level"],
                "redacted_line": l["redacted_line"],
                "is_critical": bool(l["is_critical"]),
                "created_at": l["created_at"],
            }
            for l in logs
        ]
        raw_logs = [
            {
                "id": l["id"],
                "node_id": l["node_id"],
                "service": l["service"],
                "level": l["level"],
                "raw_line": l["raw_line"],
                "is_critical": bool(l["is_critical"]),
                "created_at": l["created_at"],
            }
            for l in logs
        ]
        lead_node = str(logs[0]["node_id"]) if logs else ""

        # Step 1: L1 (silent triage — never dumps raw log summaries into group chat)
        l1_res = self._invoke_agent("L1", {"kind": "logs", "logs": redacted_logs})
        if not l1_res:
            if self.get_mode() != "paused":
                self.db.mark_logs_retry(
                    log_ids, stage="l1_retry", error="L1 unavailable", base_backoff_sec=self._retry_backoff_sec
                )
            return {"processed": 0, "halted": "l1_retry" if self.get_mode() != "paused" else "paused"}
        l1_p = l1_res.parsed
        if l1_p.get("action") == "silent" or l1_p.get("severity") == "noise":
            self.db.mark_logs_processed(log_ids, stage="l1_noise")
            if l1_p.get("summary"):
                self._record_activity("L1", "triage", "Разбор логов: шум", detail=str(l1_p.get("summary")), node_id=lead_node, status="noise")
            return {"processed": len(log_ids), "l1": "noise"}

        self.db.update_logs_stage(log_ids, stage="l1_done")
        self._log_internal("INFO", f"[L1->{l1_p.get('to') or 'L2'}][{l1_p.get('severity', 'medium')}] {l1_p.get('summary', '')}")
        self._record_activity(
            "L1",
            "triage",
            f"Сигнал [{str(l1_p.get('severity', 'medium')).upper()}] -> {l1_p.get('to') or 'L2'}",
            detail=str(l1_p.get("summary") or ""),
            node_id=lead_node,
            status=str(l1_p.get("severity") or "medium"),
        )

        # Step 2: L2 (silent cross-service triage; speaks in group ONLY when escalating a new incident to L3)
        l2_res = self._invoke_agent("L2", {"kind": "logs", "l1_report": l1_p, "logs": redacted_logs})
        if not l2_res:
            if self.get_mode() != "paused":
                self.db.mark_logs_retry(
                    log_ids, stage="l2_retry", error="L2 unavailable", base_backoff_sec=self._retry_backoff_sec
                )
            return {"processed": 0, "halted": "l2_retry" if self.get_mode() != "paused" else "paused"}
        l2_p = l2_res.parsed
        l2_tools = [
            f"{t.get('name')}({t.get('node', '')}:{t.get('target', '')})"
            for t in (l2_p.get("tools") or [])
            if isinstance(t, dict)
        ]
        self._record_activity(
            "L2",
            "diagnosis",
            f"Диагностика: {l2_p.get('verdict', 'monitor')}",
            detail=f"{l2_p.get('message', '')}\nПервопричина: {l2_p.get('root_cause', '-')}",
            commands=l2_tools,
            node_id=lead_node,
            status=str(l2_p.get("verdict") or "monitor"),
        )

        if l2_p.get("verdict") != "escalate_l3":
            self.db.mark_logs_processed(log_ids, stage="l2_done")
            self._log_internal("INFO", f"[L2 {l2_p.get('verdict', 'monitor')}] {l2_p.get('message', '')}")
            return {"processed": len(log_ids), "l2_verdict": l2_p.get("verdict")}

        # Smart incident deduplication: fingerprint + quiet-reset (5m) + severity/volume escalation
        # Recorded ONLY after L3 succeeds, and never suppresses retries of an earlier failed attempt
        fp_key: str | None = None
        fp_label = ""
        sev_rank = self._severity_rank(l1_p, logs)
        crit_count = sum(1 for l in logs if l.get("is_critical")) or len(logs)
        is_retry_batch = any(int(l.get("attempts") or 0) > 0 for l in logs)
        if self.get_mode() != "simulator" and raw_logs:
            fp_key, fp_label = self._build_incident_fingerprint(logs, l1_p, l2_p)
            if not is_retry_batch:
                now_ts = time.monotonic()
                existing = self._open_incidents.get(fp_key)
                if existing is not None:
                    quiet_elapsed = now_ts - float(existing["last_seen"])
                    escalated_sev = sev_rank > int(existing["severity"])
                    volume_spike = crit_count >= max(3, int(existing["batch_size"]) * 3)
                    if quiet_elapsed < self._incident_quiet_reset_sec and not escalated_sev and not volume_spike:
                        existing["last_seen"] = now_ts
                        existing["suppressed_count"] = int(existing["suppressed_count"]) + 1
                        cnt = existing["suppressed_count"]
                        self.db.mark_logs_processed(log_ids, stage="dedup")
                        self._log_internal(
                            "INFO",
                            f"[DEDUP #{cnt}] Повтор того же инцидента ({fp_label}) — L3 уже в курсе, без спама.",
                        )
                        self._record_activity(
                            "L2",
                            "dedup",
                            f"Повтор инцидента #{cnt} (L3 уже в курсе)",
                            detail=f"Сигнатура: {fp_label}\nПодавлен повторный вызов L3 (критичность и частота не выросли). Новые ошибки в этом сервисе пройдут сразу.",
                            node_id=lead_node,
                            status="dedup",
                        )
                        return {"processed": len(log_ids), "l3": "dedup", "suppressed_count": cnt}

        self.db.update_logs_stage(log_ids, stage="l2_done")

        # Publish concise L1 -> L2 dialogue to group chat only on real new L3 escalation
        l1_msg = self.db.add_message(
            channel="group",
            sender="L1",
            recipient="L2",
            msg_type="triage",
            content=f"{l1_p.get('summary', '')}",
            metadata={"severity": l1_p.get('severity', 'medium')},
        )
        self.emit({"type": "message", "message": l1_msg})

        l2_msg = self.db.add_message(
            channel="group",
            sender="L2",
            recipient="L3",
            msg_type="diagnosis",
            content=f"{l2_p.get('message', '')}\nПервопричина: {l2_p.get('root_cause', '-')}",
            metadata={"verdict": l2_p.get("verdict"), "tools": l2_p.get("tools", [])},
        )
        self.emit({"type": "message", "message": l2_msg})

        # Step 3: L3 (redacted by default for all external LLMs unless explicitly disabled)
        l3_logs_payload = redacted_logs if self.settings.redact_l3_logs else raw_logs
        l3_res = self._invoke_agent("L3", {"kind": "logs", "l2_report": l2_p, "logs": l3_logs_payload})
        if not l3_res:
            if self.get_mode() != "paused":
                self.db.mark_logs_retry(
                    log_ids, stage="l3_retry", error="L3 unavailable", base_backoff_sec=self._retry_backoff_sec
                )
            return {"processed": 0, "halted": "l3_retry" if self.get_mode() != "paused" else "paused"}
        l3_p = l3_res.parsed

        # Execute read_tools until L3 finishes (no hard step cap, only exact duplicate guard)
        seen_bg_tools: set[str] = set()
        while True:
            read_tools = l3_p.get("read_tools") or []
            if not (read_tools and (l3_p.get("action") == "read_tool" or not (l3_p.get("plan") or {}).get("commands"))):
                break
            tool_outputs = []
            new_calls = 0
            for t in read_tools:
                if isinstance(t, dict):
                    sig = json.dumps(t, sort_keys=True, ensure_ascii=False)
                    if sig in seen_bg_tools:
                        tool_outputs.append({"tool": t, "output": "[DUPLICATE] Уже проверялось выше. Не повторяй этот вызов — переходи к выводу или plan."})
                        continue
                    seen_bg_tools.add(sig)
                    new_calls += 1
                    out = self._run_l3_read_tool(t)
                    llm_out = redact_text(out) if self.settings.redact_l3_logs else out
                    tool_outputs.append({"tool": t, "output": llm_out})
                    self._record_activity(
                        "L3",
                        "read_tool",
                        f"Инспекция: {t.get('name')} ({t.get('node', 'local-server')})",
                        detail=llm_out[:900],
                        commands=[f"{t.get('name')} {t.get('target', '')}"],
                        node_id=str(t.get("node") or "local-server"),
                    )
            if new_calls == 0:
                break
            l3_res2 = self._invoke_agent(
                "L3",
                {
                    "kind": "logs",
                    "read_tool_results": tool_outputs,
                    "instruction": "Проанализируй результаты read_tools. Не повторяй уже вызванные проверки: либо запроси новые read_tools, либо дай финальный вывод/plan с read_tools=[].",
                },
            )
            if not l3_res2:
                if self.get_mode() != "paused":
                    self.db.mark_logs_retry(
                        log_ids, stage="l3_retry", error="L3 follow-up unavailable", base_backoff_sec=self._retry_backoff_sec
                    )
                return {"processed": 0, "halted": "l3_retry" if self.get_mode() != "paused" else "paused"}
            l3_p = l3_res2.parsed

        plan = l3_p.get("plan")
        if not plan or not plan.get("commands"):
            if fp_key is not None:
                now_done = time.monotonic()
                self._open_incidents[fp_key] = {
                    "first_seen": now_done,
                    "last_seen": now_done,
                    "severity": sev_rank,
                    "batch_size": crit_count,
                    "suppressed_count": 0,
                    "label": fp_label,
                }
            self.db.mark_logs_processed(log_ids, stage="done")
            l3_text = l3_p.get("message", "Диагностика завершена.")
            m = self.db.add_message("group", "L3", l3_text, recipient="group")
            self.emit({"type": "message", "message": m})
            self._record_activity("L3", "diagnosis", "Итог диагностики L3 (без команд)", detail=l3_text, status="ok")
            return {"processed": len(log_ids), "l3": "chat_only"}

        review_res = self._run_overseer_review_cycle(l3_p, l3_logs_payload, redacted_logs)
        if review_res.get("halted") and self.get_mode() != "paused":
            self.db.mark_logs_retry(
                log_ids, stage="overseer_retry", error="Overseer unavailable", base_backoff_sec=self._retry_backoff_sec
            )
            return {"processed": 0, **review_res}
        if fp_key is not None:
            now_done = time.monotonic()
            self._open_incidents[fp_key] = {
                "first_seen": now_done,
                "last_seen": now_done,
                "severity": sev_rank,
                "batch_size": crit_count,
                "suppressed_count": 0,
                "label": fp_label,
            }
        self.db.mark_logs_processed(log_ids, stage="done")
        return {"processed": len(log_ids), **review_res}

    def _run_overseer_review_cycle(
        self,
        l3_initial: dict[str, Any],
        raw_logs: list[dict[str, Any]],
        redacted_logs: list[dict[str, Any]],
    ) -> dict[str, Any]:
        current_l3 = l3_initial
        max_rounds = 4
        proposal: dict[str, Any] | None = None

        for round_num in range(1, max_rounds + 1):
            plan = current_l3.get("plan") or {}
            plan_cmds = [str(c).strip() for c in (plan.get("commands") or []) if str(c).strip()]
            if not plan_cmds:
                l3_txt = str(current_l3.get("message") or current_l3.get("chat_message") or "").strip()
                if l3_txt:
                    m = self.db.add_message("group", "L3", l3_txt, recipient="overseer", msg_type="chat")
                    self.emit({"type": "message", "message": m})
                    self._record_activity("L3", "chat", "Ответ L3 после REVISE (без новой заявки)", detail=l3_txt[:1000], status="ok")
                    if self.get_mode() != "simulator":
                        self._run_overseer_followup_in_group(l3_txt)
                return {"proposal_id": proposal["id"] if proposal else None, "verdict": "REVISED_NO_PLAN"}

            proposal = self.db.create_proposal(
                proposed_by="L3",
                host=str(plan.get("host") or "local-server"),
                reason=str(plan.get("reason") or "Автоматическое решение L3"),
                commands=plan_cmds,
                verify_step=str(plan.get("verify") or ""),
                backup_decision=bool(plan.get("backup_decision", False)),
                backup_note=str(plan.get("backup_note") or ""),
            )
            self.emit({"type": "proposal", "proposal": proposal})

            cmd_preview = "\n".join(f"  $ {c}" for c in proposal["commands"])
            l3_msg = self.db.add_message(
                channel="group",
                sender="L3",
                recipient="overseer",
                msg_type="proposal",
                content=(
                    f"{current_l3.get('message', '')}\n"
                    f"Заявка {proposal['id']} [{proposal['host']}]:\n{cmd_preview}\n"
                    f"Бэкап: {'да (' + proposal['backup_note'] + ')' if proposal['backup_decision'] else 'нет'} | Проверка: {proposal['verify_step']}"
                ),
                metadata={"proposal_id": proposal["id"]},
            )
            self.emit({"type": "message", "message": l3_msg})
            self._record_activity(
                "L3",
                "proposal",
                f"Заявка {proposal['id']} на {proposal['host']}",
                detail=f"{current_l3.get('message', '')}\nПроверка: {proposal['verify_step']}",
                commands=proposal["commands"],
                node_id=proposal["host"],
                status="pending",
            )

            # Build redacted summary for Overseer (isolated from raw untrusted external strings)
            redacted_chat = "\n".join(
                f"{m['sender']}: {redact_text(m['content'])}" for m in self.db.get_messages("group", limit=10)
            )
            recent_l3_tools = [
                f"[{a['created_at'][11:19]}] {a['title']} ({a.get('node_id', '')}): {redact_text(a.get('detail') or '')[:550]}"
                for a in self.db.get_activity(limit=16)
                if a.get("agent_id") == "L3" and a.get("action_type") == "read_tool"
            ][:6]
            ov_res = self._invoke_agent(
                "overseer",
                {
                    "kind": "proposal_review",
                    "round": round_num,
                    "proposal": {
                        "id": proposal["id"],
                        "host": proposal["host"],
                        "reason": redact_text(proposal["reason"]),
                        "commands": [redact_text(c) for c in proposal["commands"]],
                        "verify": redact_text(proposal["verify_step"]),
                        "backup_decision": bool(proposal["backup_decision"]),
                    },
                    "l3_recent_read_tools": "\n---\n".join(recent_l3_tools)[:3400],
                    "recent_chat": redacted_chat,
                },
            )
            if not ov_res:
                return {"halted": "paused", "proposal_id": proposal["id"]}

            ov = ov_res.parsed
            # Allow Overseer up to 3 sandboxed read_tools rounds to verify logs before verdict
            if self.get_mode() != "simulator":
                for _ov_round in range(3):
                    ov_tools = ov.get("read_tools") or []
                    if not (ov_tools and (ov.get("action") == "read_tool" or str(ov.get("verdict") or "").upper() == "WATCH")):
                        break
                    ov_outs = []
                    for t in ov_tools[:3]:
                        if isinstance(t, dict):
                            out = self.executor.run_overseer_read_tool(t, db=self.db)
                            ov_outs.append({"tool": t, "output": out})
                            self._record_activity(
                                "overseer",
                                "read_tool",
                                f"Проверка Присмотрщика: {t.get('name')} ({t.get('node', 'all')})",
                                detail=out[:800],
                                node_id=str(t.get("node") or "all"),
                            )
                    ov_res2 = self._invoke_agent(
                        "overseer",
                        {
                            "kind": "proposal_review",
                            "round": round_num,
                            "proposal_id": proposal["id"],
                            "read_tool_results": ov_outs,
                            "instruction": "Вынеси финальный вердикт (APPROVE/REVISE/VETO) с read_tools=[] и точным target_proposal_id.",
                        },
                    )
                    if not ov_res2:
                        break
                    ov = ov_res2.parsed

            verdict = str(ov.get("verdict") or "WATCH").upper()
            target_pid = ov.get("target_proposal_id")
            if verdict == "APPROVE" and target_pid and str(target_pid) != str(proposal["id"]):
                verdict = "REVISE"
                ov["chat_message"] = (str(ov.get("chat_message") or "") + f" [Авто-проверка: target_proposal_id={target_pid} не совпал с {proposal['id']}]").strip()
            ov_chat_txt = str(ov.get("chat_message") or "").replace("\\n", "\n")
            ov_fix_txt = str(ov.get("suggested_fix") or "").replace("\\n", "\n")
            ov_msg = self.db.add_message(
                channel="group",
                sender="overseer",
                recipient=ov.get("to") or "group",
                msg_type=f"verdict_{verdict.lower()}",
                content=f"[{verdict}] {ov_chat_txt}"
                + (f"\nПредлагаемая правка: {ov_fix_txt}" if ov_fix_txt else ""),
                metadata={"proposal_id": proposal["id"], "verdict": verdict},
            )
            self.emit({"type": "message", "message": ov_msg})
            self._record_activity(
                "overseer",
                "verdict",
                f"Вердикт {verdict} по {proposal['id']}",
                detail=str(ov.get("chat_message") or "") + (f"\nПравка: {ov['suggested_fix']}" if ov.get("suggested_fix") else ""),
                commands=[str(ov["suggested_fix"])] if ov.get("suggested_fix") else [],
                node_id=proposal["host"],
                status=verdict.lower(),
            )

            # Handle force_compact if triggered by Overseer
            fc = ov.get("force_compact")
            if isinstance(fc, dict) and fc.get("agent") in DEFAULT_AGENTS:
                c_res = self.context.compact(
                    fc["agent"],
                    triggered_by="overseer",
                    reason=str(fc.get("reason") or "Принудительная очистка Присмотрщиком"),
                    on_event=self.emit,
                )
                self._record_activity(
                    "overseer",
                    "compaction",
                    f"Принудительное сжатие {fc['agent']}",
                    detail=f"{c_res['before_tokens']} -> {c_res['after_tokens']} токенов. {fc.get('reason', '')}",
                    status="compacted",
                )

            # Handle Overseer Telegram alert
            if ov.get("tg_alert"):
                self.tg.send("overseer_alert", "overseer", str(ov["tg_alert"]))
                self.emit({"type": "tg_outbox", "outbox": self.db.get_tg_outbox()})

            if verdict == "APPROVE":
                sig = self.executor.sign_approval(proposal["id"], proposal["commands"])
                proposal = self.db.update_proposal(
                    proposal["id"],
                    status="approved",
                    overseer_verdict="APPROVE",
                    overseer_comment=ov.get("chat_message", ""),
                    approval_hmac=sig,
                )
                self.emit({"type": "proposal", "proposal": proposal})

                self._set_agent_status("L3", "working")
                try:
                    exec_res = self.executor.execute_proposal(proposal, mode=self.get_mode())
                finally:
                    self._set_agent_status("L3", "idle")
                status_ru = {
                    "executed": "Выполнено",
                    "executed_dry_run": "Тестовый прогон (SHADOW)",
                    "exec_failed": "Ошибка выполнения",
                }.get(exec_res["status"], exec_res["status"])
                tg_rep = str(current_l3.get("tg_report") or "").strip() or (
                    f"{status_ru} ({proposal['host']}): {proposal['reason']}"
                )
                proposal = self.db.update_proposal(
                    proposal["id"],
                    status=exec_res["status"],
                    exec_output=exec_res["output"],
                    tg_report=tg_rep,
                )
                self.emit({"type": "proposal", "proposal": proposal})

                res_msg = self.db.add_message(
                    channel="group",
                    sender="L3",
                    recipient="owner",
                    msg_type="exec_result",
                    content=f"Результат {proposal['id']} [{exec_res['status']}]:\n{exec_res['output']}\n\nОтчёт в TG: {tg_rep}",
                    metadata={"proposal_id": proposal["id"]},
                )
                self.emit({"type": "message", "message": res_msg})
                # Sync execution outcome into both L3 and Overseer active history so neither forgets completed proposals
                exec_mem = f"[EXEC_RESULT {proposal['id']} status={exec_res['status']} host={proposal['host']}]\n{exec_res['output'][:2000]}"
                self.context.append_and_check("L3", "user", exec_mem, on_event=self.emit)
                self.context.append_and_check("overseer", "user", redact_text(exec_mem), on_event=self.emit)
                self._record_activity(
                    "L3",
                    "exec",
                    f"Выполнено {proposal['id']} [{exec_res['status']}]",
                    detail=f"{exec_res['output'][:1500]}\nTG: {tg_rep}",
                    commands=proposal["commands"],
                    node_id=proposal["host"],
                    status=exec_res["status"],
                )

                self.tg.send("l3_report", "L3", tg_rep)
                self.emit({"type": "tg_outbox", "outbox": self.db.get_tg_outbox()})
                return {"proposal_id": proposal["id"], "verdict": "APPROVE", "exec_status": exec_res["status"]}

            if verdict == "VETO":
                proposal = self.db.update_proposal(
                    proposal["id"],
                    status="vetoed",
                    overseer_verdict="VETO",
                    overseer_comment=ov.get("chat_message", ""),
                    overseer_suggested_fix=str(ov.get("suggested_fix") or ""),
                )
                self.emit({"type": "proposal", "proposal": proposal})
                return {"proposal_id": proposal["id"], "verdict": "VETO"}

            if verdict == "REVISE" and round_num < max_rounds:
                self.db.update_proposal(
                    proposal["id"],
                    status="revised",
                    overseer_verdict="REVISE",
                    overseer_comment=ov.get("chat_message", ""),
                    overseer_suggested_fix=str(ov.get("suggested_fix") or ""),
                )
                self.emit({"type": "proposal", "proposal": self.db.get_proposal(proposal["id"])})
                l3_rev = self._invoke_agent(
                    "L3",
                    {
                        "kind": "logs",
                        "overseer_feedback": ov.get("chat_message", ""),
                        "overseer_suggested_fix": str(ov.get("suggested_fix") or ""),
                        "logs": redacted_logs if self.settings.redact_l3_logs else raw_logs,
                        "instruction": "Сначала выполни нужные read_tools для закрытия замечаний Присмотрщика; затем верни обновлённый полный plan (с commands, verify, backup_decision) и read_tools=[]. Не отправляй пустой plan.",
                    },
                )
                if not l3_rev:
                    return {"halted": "paused", "proposal_id": proposal["id"]}
                rev_p = l3_rev.parsed
                if self.get_mode() != "simulator":
                    seen_rev_tools: set[str] = set()
                    while True:
                        rt = rev_p.get("read_tools") or []
                        if not rt:
                            break
                        outs = []
                        new_calls = 0
                        for t in rt:
                            if isinstance(t, dict):
                                sig = json.dumps(t, sort_keys=True, ensure_ascii=False)
                                if sig in seen_rev_tools:
                                    outs.append({"tool": t, "output": "[DUPLICATE] Уже проверялось выше. Переходи к обновлённому plan."})
                                    continue
                                seen_rev_tools.add(sig)
                                new_calls += 1
                                out = self._run_l3_read_tool(t)
                                llm_out = redact_text(out) if self.settings.redact_l3_logs else out
                                outs.append({"tool": t, "output": llm_out})
                                self._record_activity(
                                    "L3",
                                    "read_tool",
                                    f"Допроверка L3 (REVISE): {t.get('name')} ({t.get('node', 'local-server')})",
                                    detail=llm_out[:1000],
                                    commands=[f"{t.get('name')} {t.get('target', '')}"],
                                    node_id=str(t.get("node") or "local-server"),
                                )
                        if new_calls == 0:
                            break
                        l3_rev2 = self._invoke_agent(
                            "L3",
                            {
                                "kind": "logs",
                                "overseer_feedback": ov.get("chat_message", ""),
                                "read_tool_results": outs,
                                "instruction": "Замечания Присмотрщика проверены. Если нужны ещё проверки — запроси новые read_tools; иначе верни обновлённый полный plan (commands, verify, backup_decision) с read_tools=[].",
                            },
                        )
                        if not l3_rev2:
                            return {"halted": "paused", "proposal_id": proposal["id"]}
                        rev_p = l3_rev2.parsed
                current_l3 = rev_p
                continue

        return {"proposal_id": proposal["id"] if proposal else None, "verdict": "UNRESOLVED"}

    # ---------- Owner Chat (Group & DM) ----------
    def handle_owner_message(self, channel: str, text: str) -> dict[str, Any]:
        owner_msg = self.db.add_message(
            channel=channel,
            sender="owner",
            recipient=channel.replace("dm:", "") if channel.startswith("dm:") else "all",
            msg_type="chat",
            content=text,
        )
        self.emit({"type": "message", "message": owner_msg})

        if channel.startswith("dm:"):
            target = channel.split(":", 1)[1]
            if target not in DEFAULT_AGENTS:
                return {"owner_message": owner_msg, "replies": []}
            targets = [target]
        else:
            targets = self._detect_mentions(text)

        low_owner = text.lower()
        explicit_overseer = channel == "dm:overseer" or any(
            k in low_owner for k in ("@overseer", "присмотрщик", "аудитор", "@all")
        )
        last_l3_reply = ""
        last_l3_evidence: list[str] = []
        l3_ran_proposal = False

        replies: list[dict[str, Any]] = []
        for aid in targets:
            silent_audit = (
                channel == "group"
                and aid == "overseer"
                and not explicit_overseer
                and self.get_mode() != "simulator"
            )
            if silent_audit and l3_ran_proposal:
                continue

            chat_payload: dict[str, Any] = {"kind": "owner_chat", "channel": channel, "owner_message": text}
            if channel == "group":
                recent_msgs = self.db.get_messages("group", limit=8)
                chat_payload["recent_group_chat"] = "\n".join(
                    f"[{m['created_at'][11:19]}] {m['sender']} ({m['msg_type']}): "
                    f"{(redact_text(m['content']) if aid == 'overseer' else m['content'])[:700]}"
                    for m in recent_msgs
                )
            if silent_audit and last_l3_reply:
                chat_payload["audit_mode"] = True
                chat_payload["owner_question"] = text
                chat_payload["l3_reply"] = redact_text(last_l3_reply)
                if last_l3_evidence:
                    chat_payload["l3_tool_evidence"] = "\n---\n".join(last_l3_evidence[-6:])[:3200]
                chat_payload["instruction"] = (
                    "ТИХИЙ АУДИТ ОТВЕТА L3. Владелец задал вопрос (см. owner_question), и L3 уже ответил (см. l3_reply) "
                    "на основании проверок из l3_tool_evidence. "
                    "ПО УМОЛЧАНИЮ МОЛЧИ: верни action='silent', chat_message='', next_turn='none'. "
                    "Вмешивайся в чат (action='chat') ТОЛЬКО при серьёзной проблеме: если L3 откровенно врёт/выдумывает цифры "
                    "вопреки l3_tool_evidence или exec_result, упустил критическую аварию или предлагает опасное действие. "
                    "НЕ придирайся к мелочам, терминологии и не требуй повторного вывода команд, которые уже видны в l3_tool_evidence."
                )
            res = self._invoke_agent(
                aid,
                chat_payload,
                channel_for_history=channel,
            )
            if not res:
                continue
            p = res.parsed

            # For L3: execute requested read_tools without artificial step cap (exact duplicate guard only)
            if aid == "L3" and self.get_mode() != "simulator":
                seen_chat_tools: set[str] = set()
                while True:
                    read_tools = p.get("read_tools") or []
                    if not read_tools:
                        break
                    tool_outputs = []
                    new_calls = 0
                    for t in read_tools:
                        if isinstance(t, dict):
                            sig = json.dumps(t, sort_keys=True, ensure_ascii=False)
                            if sig in seen_chat_tools:
                                tool_outputs.append({"tool": t, "output": "[DUPLICATE] Уже проверялось выше. Не повторяй этот вызов — переходи к выводу или plan."})
                                continue
                            seen_chat_tools.add(sig)
                            new_calls += 1
                            out = self._run_l3_read_tool(t)
                            llm_out = redact_text(out) if self.settings.redact_l3_logs else out
                            tool_outputs.append({"tool": t, "output": llm_out})
                            last_l3_evidence.append(
                                f"[{t.get('name')} on {t.get('node', 'local-server')}: {t.get('target', '')}]\n{redact_text(out)[:600]}"
                            )
                            self._record_activity(
                                "L3",
                                "read_tool",
                                f"Инспекция: {t.get('name')} ({t.get('node', 'local-server')})",
                                detail=llm_out[:1000],
                                commands=[f"{t.get('name')} {t.get('target', '')}"],
                                node_id=str(t.get("node") or "local-server"),
                            )
                    if new_calls == 0:
                        break
                    follow = self._invoke_agent(
                        "L3",
                        {
                            "kind": "owner_chat",
                            "channel": channel,
                            "owner_message": text,
                            "read_tool_results": tool_outputs,
                            "instruction": "Продолжай расследование по результатам read_tools без повторения уже сделанных проверок: либо запроси новые read_tools, либо дай финальный чёткий итог на русском языке (с read_tools=[]) / plan для Присмотрщика.",
                        },
                        channel_for_history=channel,
                    )
                    if not follow:
                        p = {
                            **p,
                            "message": (str(p.get("message") or "").strip() + "\n\n[Остановлено: ошибка OpenRouter на следующем шаге — вероятнее всего нехватка кредитов (HTTP 402) или пауза. Подробности в логах black-ice.]").strip(),
                        }
                        break
                    res = follow
                    p = res.parsed

                plan = p.get("plan")
                if isinstance(plan, dict) and plan.get("commands"):
                    l3_ran_proposal = True
                    self._run_overseer_review_cycle(p, [], [])
                    continue

            # For Overseer: allow up to 3 sandboxed redacted read_tools rounds to verify facts directly
            if aid == "overseer" and self.get_mode() != "simulator":
                for _ov_r in range(3):
                    ov_tools = p.get("read_tools") or []
                    if not ov_tools:
                        break
                    ov_outs = []
                    for t in ov_tools[:3]:
                        if isinstance(t, dict):
                            out = self.executor.run_overseer_read_tool(t, db=self.db)
                            ov_outs.append({"tool": t, "output": out})
                            self._record_activity(
                                "overseer",
                                "read_tool",
                                f"Проверка Присмотрщика: {t.get('name')} ({t.get('node', 'all')})",
                                detail=out[:800],
                                node_id=str(t.get("node") or "all"),
                            )
                    follow_ov = self._invoke_agent(
                        "overseer",
                        {
                            "kind": "owner_chat",
                            "channel": channel,
                            "owner_message": text,
                            "read_tool_results": ov_outs,
                            "instruction": (
                                "Если после проверки фактов ответ L3 корректен и замечаний нет — верни action='silent', chat_message='', next_turn='none'. "
                                "Если нашёл ошибку/недоговорку/ложь — раскритикуй коротко с action='chat' и read_tools=[]."
                                if silent_audit
                                else "Дай финальный ответ в чат на русском с read_tools=[]."
                            ),
                        },
                        channel_for_history=channel,
                    )
                    if not follow_ov:
                        break
                    res = follow_ov
                    p = res.parsed

            if silent_audit and (str(p.get("action") or "").lower() == "silent" or not str(p.get("chat_message") or p.get("message") or "").strip()):
                self._record_activity(
                    "overseer",
                    "audit_silent",
                    "Тихий аудит ответа L3: замечаний нет",
                    detail="Присмотрщик проверил ответ L3 и не стал дублировать его в чат.",
                    status="ok",
                )
                continue

            reply_text = str(p.get("message") or p.get("chat_message") or p.get("summary") or res.raw_text or "").strip().replace("\\n", "\n")
            if not reply_text:
                self._log_internal("WARN", f"[{aid}] Пустой ответ модели в {channel} пропущен.")
                continue
            if aid == "L3":
                last_l3_reply = reply_text
            msg = self.db.add_message(
                channel=channel,
                sender=aid,
                recipient="owner" if channel.startswith("dm:") else (p.get("to") or "group"),
                msg_type="chat",
                content=reply_text,
            )
            self.emit({"type": "message", "message": msg})
            self._record_activity(
                aid,
                "chat",
                f"Ответ в {channel}",
                detail=reply_text[:1000],
                status="ok",
            )
            replies.append(msg)

            # Actually deliver tg_report / tg_alert requested during chat
            if aid == "L3" and str(p.get("tg_report") or "").strip():
                tg_txt = str(p["tg_report"]).strip()
                self.tg.send("l3_report", "L3", tg_txt)
                self.emit({"type": "tg_outbox", "outbox": self.db.get_tg_outbox()})
                self._record_activity("L3", "tg_report", "Отправлен отчёт в Telegram", detail=tg_txt[:1000], status="ok")
            elif aid == "overseer" and str(p.get("tg_alert") or "").strip():
                tg_txt = str(p["tg_alert"]).strip()
                self.tg.send("overseer_alert", "overseer", tg_txt)
                self.emit({"type": "tg_outbox", "outbox": self.db.get_tg_outbox()})
                self._record_activity("overseer", "tg_alert", "Отправлена тревога в Telegram", detail=tg_txt[:1000], status="warn")

            # In group chat, follow explicit next_turn protocol (with progress guard & branch budget cap, up to 6 rounds)
            if channel == "group" and aid == "overseer" and self.get_mode() != "simulator" and "L3" not in targets[targets.index(aid) + 1 :]:
                if self._resolve_next_turn(p, "overseer", reply_text) == "L3":
                    replies.extend(self._run_l3_overseer_dialog_in_group(reply_text, max_rounds=6))

            if channel == "group" and aid == "L3" and self.get_mode() != "simulator" and "overseer" not in targets[targets.index(aid) + 1 :]:
                if self._resolve_next_turn(p, "L3", reply_text, msg.get("recipient")) == "overseer":
                    ov_final, ov_parsed = self._run_overseer_followup_in_group(reply_text)
                    if ov_final:
                        replies.append(ov_final)
                        if self._resolve_next_turn(ov_parsed, "overseer", ov_final.get("content") or "") == "L3":
                            replies.extend(self._run_l3_overseer_dialog_in_group(ov_final["content"], max_rounds=5))

        return {"owner_message": owner_msg, "replies": replies}

    @staticmethod
    def _text_similarity(a: str, b: str) -> float:
        wa = set(re.findall(r"[a-zа-яё0-9]{3,}", (a or "").lower()))
        wb = set(re.findall(r"[a-zа-яё0-9]{3,}", (b or "").lower()))
        if not wa or not wb:
            return 0.0
        return len(wa & wb) / max(len(wa | wb), 1)

    @classmethod
    def _resolve_next_turn(cls, parsed: dict[str, Any] | None, sender: str, text: str, recipient: str | None = None) -> str:
        raw_nt = str((parsed or {}).get("next_turn") or "").strip().lower()
        if raw_nt in {"none", "owner", "stop", "done"}:
            return "owner" if raw_nt == "owner" else "none"
        if cls._is_closing_ack(text):
            return "none"
        if raw_nt in {"l3", "overseer"}:
            target = "L3" if raw_nt == "l3" else "overseer"
            return target if target != sender else "none"
        if sender == "overseer":
            return "L3" if cls._overseer_asks_l3(text) else "none"
        if sender == "L3":
            return "overseer" if cls._l3_asks_overseer(text, recipient) else "none"
        return "none"

    @staticmethod
    def _is_closing_ack(text: str) -> bool:
        low = (text or "").lower()
        closing_phrases = (
            "[veto]",
            "[approve]",
            "закрываем",
            "вопрос закрыт",
            "задача закрыта",
            "не отвечай",
            "ничего не пишем",
            "дальше ничего не",
            "ждёт решения владельца",
            "жду решения владельца",
            "ждём решения владельца",
            "без твоего разрешения",
            "только после «го»",
            "новых правок и заявок не",
            "больше ничего не готовь",
            "вопросов нет",
            "зацикливание",
        )
        return any(p in low for p in closing_phrases)

    @classmethod
    def _l3_asks_overseer(cls, text: str, recipient: str | None = None) -> bool:
        if cls._is_closing_ack(text):
            return False
        low = (text or "").lower()
        return recipient == "overseer" or any(k in low for k in ("присмотрщик", "overseer", "жду approve", "прошу approve", "подтверди"))

    @classmethod
    def _overseer_asks_l3(cls, text: str) -> bool:
        if cls._is_closing_ack(text):
            return False
        low = (text or "").lower()
        return any(
            k in low
            for k in (
                "проверь",
                "проверьте",
                "пришли ",
                "пришлите",
                "покажи",
                "покажите",
                "жду от тебя",
                "жду вывод",
                "жду результаты",
                "нужно до",
                "нужно закрыть",
                "доработай",
                "исправь",
                "переделай",
            )
        )

    def _run_l3_overseer_dialog_in_group(
        self,
        overseer_prompt: str,
        max_rounds: int = 6,
        max_branch_cost_usd: float = 0.05,
    ) -> list[dict[str, Any]]:
        dialog_replies: list[dict[str, Any]] = []
        current_prompt = overseer_prompt
        start_cost = float(self.budget.status().get("cost_usd") or 0.0)
        stagnant_rounds = 0
        prev_l3_txt = ""

        for rnd in range(1, max_rounds + 1):
            branch_spent = float(self.budget.status().get("cost_usd") or 0.0) - start_cost
            if branch_spent >= max_branch_cost_usd:
                self._log_internal("INFO", f"[DIALOG_GUARD] Переговоры L3<->overseer остановлены по лимиту ветки (${branch_spent:.3f} >= ${max_branch_cost_usd:.2f}).")
                break

            l3_fu = self._invoke_agent(
                "L3",
                {
                    "kind": "owner_chat",
                    "channel": "group",
                    "owner_message": f"[Запрос Присмотрщика в общем чате, раунд {rnd}/{max_rounds}]: {current_prompt}",
                    "instruction": "Закрой замечания Присмотрщика через read_tools (без повторов). Если готовы конкретные команды правки — верни полный plan (host, reason, commands, verify, backup_decision) с read_tools=[]. Обязательно укажи next_turn: 'overseer' (только если есть новые факты/diff), 'owner' (нужно решение владельца) или 'none' (вопрос закрыт).",
                },
                channel_for_history="group",
            )
            if not l3_fu:
                break
            fp = l3_fu.parsed
            seen_fu: set[str] = set()
            tools_ran_in_round = 0
            while True:
                rt = fp.get("read_tools") or []
                if not rt:
                    break
                outs = []
                nc = 0
                for t in rt:
                    if isinstance(t, dict):
                        sig = json.dumps(t, sort_keys=True, ensure_ascii=False)
                        if sig in seen_fu:
                            outs.append({"tool": t, "output": "[DUPLICATE] Уже проверялось выше. Переходи к выводу или plan."})
                            continue
                        seen_fu.add(sig)
                        nc += 1
                        tools_ran_in_round += 1
                        out = self._run_l3_read_tool(t)
                        llm_out = redact_text(out) if self.settings.redact_l3_logs else out
                        outs.append({"tool": t, "output": llm_out})
                        self._record_activity(
                            "L3",
                            "read_tool",
                            f"Инспекция (раунд {rnd}): {t.get('name')} ({t.get('node', 'local-server')})",
                            detail=llm_out[:900],
                            node_id=str(t.get("node") or "local-server"),
                        )
                if nc == 0:
                    break
                l3_fu2 = self._invoke_agent(
                    "L3",
                    {
                        "kind": "owner_chat",
                        "channel": "group",
                        "read_tool_results": outs,
                        "instruction": "Если нужны ещё проверки — запроси новые read_tools; иначе верни полный plan (если готовы команды) или чёткий ответ Присмотрщику с read_tools=[] и next_turn ('overseer'|'owner'|'none').",
                    },
                    channel_for_history="group",
                )
                if not l3_fu2:
                    break
                l3_fu = l3_fu2
                fp = l3_fu.parsed

            plan = fp.get("plan")
            if isinstance(plan, dict) and any(str(c).strip() for c in (plan.get("commands") or [])):
                self._run_overseer_review_cycle(fp, [], [])
                break

            fu_txt = str(fp.get("message") or fp.get("chat_message") or "").strip().replace("\\n", "\n")
            if not fu_txt:
                break
            fu_msg = self.db.add_message("group", "L3", fu_txt, recipient="overseer", msg_type="chat")
            self.emit({"type": "message", "message": fu_msg})
            self._record_activity("L3", "chat", f"Ответ Присмотрщику в group (раунд {rnd})", detail=fu_txt[:1000], status="ok")
            dialog_replies.append(fu_msg)

            # Explicit handoff & progress guard
            if self._resolve_next_turn(fp, "L3", fu_txt, "overseer") != "overseer":
                break
            if prev_l3_txt and self._text_similarity(prev_l3_txt, fu_txt) > 0.75:
                self._log_internal("INFO", "[DIALOG_GUARD] Повтор реплики L3 (>75% схожести) — остановка переговоров.")
                break
            prev_l3_txt = fu_txt
            if tools_ran_in_round > 0:
                stagnant_rounds = 0
            else:
                stagnant_rounds += 1
                if stagnant_rounds >= 2:
                    self._log_internal("INFO", "[DIALOG_GUARD] 2 раунда без новых read_tools/plan — остановка переговоров.")
                    break

            ov_final, ov_parsed = self._run_overseer_followup_in_group(fu_txt)
            if not ov_final:
                break
            dialog_replies.append(ov_final)
            current_prompt = ov_final.get("content") or ""
            if self._resolve_next_turn(ov_parsed, "overseer", current_prompt) != "L3":
                break
        return dialog_replies

    def _run_overseer_followup_in_group(self, l3_reply: str) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        ov_fu = self._invoke_agent(
            "overseer",
            {
                "kind": "owner_chat",
                "channel": "group",
                "owner_message": f"[Ответ L3 Присмотрщику в общем чате]: {redact_text(l3_reply)}",
                "instruction": "Ответь L3 коротко и по существу в общем чате. Обязательно укажи next_turn: 'L3' (только если от L3 прямо сейчас нужна конкретная проверка/diff), 'owner' (ждём решения владельца) или 'none' (вопрос закрыт, отвечать не нужно).",
            },
            channel_for_history="group",
        )
        if not ov_fu:
            return None, {}
        op = ov_fu.parsed
        for _ in range(2):
            ov_tools = op.get("read_tools") or []
            if not ov_tools:
                break
            ov_outs = []
            for t in ov_tools[:3]:
                if isinstance(t, dict):
                    out = self.executor.run_overseer_read_tool(t, db=self.db)
                    ov_outs.append({"tool": t, "output": out})
                    self._record_activity(
                        "overseer",
                        "read_tool",
                        f"Проверка Присмотрщика: {t.get('name')} ({t.get('node', 'all')})",
                        detail=out[:800],
                        node_id=str(t.get("node") or "all"),
                    )
            ov_fu2 = self._invoke_agent(
                "overseer",
                {
                    "kind": "owner_chat",
                    "channel": "group",
                    "read_tool_results": ov_outs,
                    "instruction": "Дай финальный короткий ответ L3 в общий чат с read_tools=[] и next_turn ('L3'|'owner'|'none').",
                },
                channel_for_history="group",
            )
            if not ov_fu2:
                break
            ov_fu = ov_fu2
            op = ov_fu.parsed
        ov_txt = str(op.get("chat_message") or op.get("message") or ov_fu.raw_text or "").strip().replace("\\n", "\n")
        if not ov_txt:
            return None, op
        ov_msg = self.db.add_message("group", "overseer", ov_txt, recipient="L3", msg_type="chat")
        self.emit({"type": "message", "message": ov_msg})
        self._record_activity("overseer", "chat", "Ответ L3 в group", detail=ov_txt[:1000], status="ok")
        return ov_msg, op

    def _detect_mentions(self, text: str) -> list[str]:
        low = text.lower()
        found: list[str] = []
        if "@all" in low or "все" in low.split():
            return ["L1", "L2", "L3", "overseer"]
        for aid, keys in [
            ("L1", ["@l1", "л1", "l1"]),
            ("L2", ["@l2", "л2", "l2"]),
            ("L3", ["@l3", "л3", "l3"]),
            ("overseer", ["@overseer", "присмотрщик", "аудитор"]),
        ]:
            if any(k in low for k in keys):
                found.append(aid)
        return found or ["L3", "overseer"]
