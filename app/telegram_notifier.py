from __future__ import annotations

import logging
from typing import Any

import httpx

from app.db import BlackIceDB
from config import Settings

logger = logging.getLogger("black_ice.tg")

# Strictly enforced owner preference: ONLY L3 reports, Overseer alerts, and 100% budget pause alerts. NO daily summary.
ALLOWED_TG_KINDS = {"l3_report", "overseer_alert", "budget_alert"}


class TelegramNotifier:
    """Delivers allowed high-signal alerts to the owner's Telegram bot and logs outbox in DB."""

    def __init__(self, db: BlackIceDB, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def send(self, kind: str, source_agent: str, text: str) -> dict[str, Any]:
        if kind not in ALLOWED_TG_KINDS:
            raise ValueError(f"Telegram kind '{kind}' is forbidden by policy (no daily summaries / L1-L2 spam)")

        token = (self.db.get_setting("telegram_bot_token") or self.settings.telegram_bot_token).strip()
        chat_id = (self.db.get_setting("telegram_admin_chat_id") or self.settings.telegram_admin_chat_id).strip()
        mode = self.db.get_setting("mode") or self.settings.mode

        if not token or not chat_id:
            return self.db.add_tg_outbox(
                kind=kind,
                source_agent=source_agent,
                text=text,
                delivered=False,
                error="bot_token_or_chat_id_not_set (queued in UI)",
            )

        if mode == "simulator":
            return self.db.add_tg_outbox(
                kind=kind,
                source_agent=source_agent,
                text=f"[SIM-TG] {text}",
                delivered=True,
                error="simulator_preview",
            )

        try:
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(url, json={"chat_id": chat_id, "text": text[:4000]})
                ok = resp.status_code == 200 and resp.json().get("ok") is True
                err = "" if ok else f"http_{resp.status_code}"
                return self.db.add_tg_outbox(kind=kind, source_agent=source_agent, text=text, delivered=ok, error=err)
        except Exception as exc:
            logger.warning("Telegram send error: %s", exc)
            return self.db.add_tg_outbox(kind=kind, source_agent=source_agent, text=text, delivered=False, error=str(exc))
