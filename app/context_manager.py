from __future__ import annotations

import math
from typing import Any, Callable

from app.db import BlackIceDB


def estimate_tokens(text: str) -> int:
    """Fast deterministic token estimator (~3.5 chars per token for mixed RU/EN/JSON)."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 3.5))


class ContextManager:
    """Manages per-agent conversation context, token ceilings, and visible group [COMPACTION] notices."""

    def __init__(self, db: BlackIceDB) -> None:
        self.db = db

    def append_and_check(
        self,
        agent_id: str,
        role: str,
        content: str,
        explicit_tokens: int | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any] | None:
        toks = explicit_tokens if explicit_tokens is not None else estimate_tokens(content)
        self.db.append_history(agent_id, role, content, toks)
        agent = self.db.get_agent(agent_id)
        if not agent:
            return None
        if int(agent["context_tokens"]) >= int(agent["context_limit"]):
            return self.compact(agent_id, triggered_by="auto_limit", reason="Достигнут лимит контекста", on_event=on_event)
        return None

    def compact(
        self,
        agent_id: str,
        triggered_by: str = "owner",
        reason: str = "Плановое сжатие",
        summarizer: Callable[[str, list[dict[str, Any]]], tuple[str, str]] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Compact an agent's active history and broadcast a visible [COMPACTION] card into the group chat."""
        history = self.db.get_active_history(agent_id)
        agent = self.db.get_agent(agent_id)
        before_tokens = int(agent["context_tokens"]) if agent else 0

        if summarizer:
            snapshot_text, public_notice = summarizer(agent_id, history)
        else:
            snapshot_text, public_notice = self._deterministic_summary(agent_id, history, reason)

        summary_tokens = estimate_tokens(snapshot_text)
        before_toks, after_toks = self.db.compact_agent_history(agent_id, snapshot_text, summary_tokens)

        # Routine auto-rotation of L1's short triage window should stay silent and not bloat L2/L3/group chat
        if agent_id == "L1" and triggered_by == "auto_limit":
            if on_event:
                on_event({"type": "agents", "agents": self.db.get_agents()})
            return {
                "agent_id": agent_id,
                "before_tokens": before_toks,
                "after_tokens": after_toks,
                "message": None,
            }

        card_text = (
            f"[COMPACTION] {agent_id} сжал память ({triggered_by}): "
            f"{before_toks:,} -> {after_toks:,} токенов.\n"
            f"Причина: {reason}\n"
            f"Итог: {public_notice}"
        )
        msg = self.db.add_message(
            channel="group",
            sender="system",
            recipient="all",
            msg_type="compaction",
            content=card_text,
            metadata={
                "agent_id": agent_id,
                "triggered_by": triggered_by,
                "before_tokens": before_toks,
                "after_tokens": after_toks,
                "reason": reason,
                "snapshot": snapshot_text,
            },
        )
        # Inject visibility into every other agent's active history so all agents see the compaction
        for other in self.db.get_agents():
            if other["agent_id"] != agent_id:
                notice = f"[Событие в группе] {card_text}"
                self.db.append_history(other["agent_id"], "system", notice, estimate_tokens(notice))

        if on_event:
            on_event({"type": "message", "message": msg})
            on_event({"type": "agents", "agents": self.db.get_agents()})

        return {
            "agent_id": agent_id,
            "before_tokens": before_toks,
            "after_tokens": after_toks,
            "message": msg,
        }

    def _deterministic_summary(
        self, agent_id: str, history: list[dict[str, Any]], reason: str
    ) -> tuple[str, str]:
        tail = history[-8:]
        lines = []
        for item in tail:
            snippet = item["content"].replace("\n", " ").strip()[:180]
            lines.append(f"- ({item['role']}): {snippet}")
        joined = "\n".join(lines) if lines else "- Активных записей не было."
        snapshot = (
            f"Агент {agent_id} | Причина: {reason}\n"
            f"Сохранено последних ключевых тезисов ({len(tail)} из {len(history)}):\n{joined}"
        )
        notice = f"Сжато {len(history)} сообщений ({reason}). Последние ключевые выводы сохранены в снимке памяти."
        return snapshot, notice
