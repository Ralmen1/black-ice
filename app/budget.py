from __future__ import annotations

from dataclasses import dataclass

from app.db import BlackIceDB
from config import DEFAULT_AGENTS, Settings


@dataclass
class BudgetStatus:
    day: str
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    daily_limit_usd: float
    limit_hit: bool
    remaining_usd: float


class BudgetGuard:
    """Enforces the hard daily OpenRouter spend ceiling (default $2.00/day)."""

    def __init__(self, db: BlackIceDB, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def status(self) -> BudgetStatus:
        row = self.db.get_budget()
        limit_usd = float(self.db.get_setting("daily_budget_usd", str(self.settings.daily_budget_usd)) or self.settings.daily_budget_usd)
        cost = float(row["cost_usd"])
        hit = bool(row["limit_hit"]) or (cost >= limit_usd)
        return BudgetStatus(
            day=row["day"],
            prompt_tokens=int(row["prompt_tokens"]),
            completion_tokens=int(row["completion_tokens"]),
            cost_usd=round(cost, 6),
            daily_limit_usd=round(limit_usd, 4),
            limit_hit=hit,
            remaining_usd=round(max(0.0, limit_usd - cost), 6),
        )

    def can_spend(self) -> bool:
        return not self.status().limit_hit

    def estimate_cost(self, agent_id: str, prompt_tokens: int, completion_tokens: int) -> float:
        spec = DEFAULT_AGENTS[agent_id]
        cost = (prompt_tokens / 1_000_000.0) * spec.price_in_per_m + (completion_tokens / 1_000_000.0) * spec.price_out_per_m
        return round(cost, 8)

    def record(self, agent_id: str, prompt_tokens: int, completion_tokens: int, count_cost: bool = True) -> tuple[BudgetStatus, bool]:
        """Record token usage. Returns (new_status, just_triggered_limit)."""
        prev = self.status()
        cost = self.estimate_cost(agent_id, prompt_tokens, completion_tokens) if count_cost else 0.0
        limit_usd = prev.daily_limit_usd
        will_hit = (prev.cost_usd + cost) >= limit_usd
        updated = self.db.add_budget_usage(prompt_tokens, completion_tokens, cost, will_hit)
        new_status = BudgetStatus(
            day=updated["day"],
            prompt_tokens=int(updated["prompt_tokens"]),
            completion_tokens=int(updated["completion_tokens"]),
            cost_usd=round(float(updated["cost_usd"]), 6),
            daily_limit_usd=limit_usd,
            limit_hit=bool(updated["limit_hit"]) or (float(updated["cost_usd"]) >= limit_usd),
            remaining_usd=round(max(0.0, limit_usd - float(updated["cost_usd"])), 6),
        )
        just_triggered = (not prev.limit_hit) and new_status.limit_hit
        return new_status, just_triggered
