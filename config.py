from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


BASE_DIR = Path(__file__).resolve().parent


def load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        os.environ.setdefault(key, val)


load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class AgentSpec:
    agent_id: str
    title: str
    role_short: str
    model: str
    context_limit: int
    price_in_per_m: float
    price_out_per_m: float
    redacted_input: bool
    prompt_file: str
    can_exec: bool = False
    can_read_unredacted: bool = False
    can_veto: bool = False


DEFAULT_AGENTS: dict[str, AgentSpec] = {
    "L1": AgentSpec(
        agent_id="L1",
        title="L1 Сканер",
        role_short="Первичный поток логов",
        model="z-ai/glm-5.3-flash",
        context_limit=12_000,
        price_in_per_m=0.040,
        price_out_per_m=0.078,
        redacted_input=True,
        prompt_file="prompts/l1.md",
    ),
    "L2": AgentSpec(
        agent_id="L2",
        title="L2 Тактик",
        role_short="Межсервисная диагностика",
        model="qwen/qwen3.7-flash",
        context_limit=200_000,
        price_in_per_m=0.030,
        price_out_per_m=0.130,
        redacted_input=True,
        prompt_file="prompts/l2.md",
    ),
    "L3": AgentSpec(
        agent_id="L3",
        title="L3 Стратег",
        role_short="Полный доступ и решения",
        model="deepseek/deepseek-v4.1-flash-1017",
        context_limit=200_000,
        price_in_per_m=0.020,
        price_out_per_m=0.200,
        redacted_input=True,
        prompt_file="prompts/l3.md",
        can_exec=True,
        can_read_unredacted=False,
    ),
    "overseer": AgentSpec(
        agent_id="overseer",
        title="Присмотрщик",
        role_short="Надзор и вето",
        model="anthropic/claude-haiku-5.5",
        context_limit=50_000,
        price_in_per_m=0.100,
        price_out_per_m=0.500,
        redacted_input=True,
        prompt_file="prompts/overseer.md",
        can_veto=True,
    ),
}


@dataclass
class Settings:
    base_dir: Path = BASE_DIR
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("BLACK_ICE_DATA_DIR", str(BASE_DIR / "data"))))
    db_path: Path = field(default_factory=lambda: Path(os.environ.get("BLACK_ICE_DB_PATH", str(BASE_DIR / "data" / "black_ice.db"))))
    prompts_dir: Path = field(default_factory=lambda: BASE_DIR / "prompts")
    web_dir: Path = field(default_factory=lambda: BASE_DIR / "web")
    nodes_file: Path = field(default_factory=lambda: Path(os.environ.get("BLACK_ICE_NODES_FILE", str(BASE_DIR / "nodes.json"))))

    host: str = field(default_factory=lambda: os.environ.get("BLACK_ICE_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.environ.get("BLACK_ICE_PORT", "8787")))
    allow_insecure_no_auth: bool = field(
        default_factory=lambda: os.environ.get("BLACK_ICE_ALLOW_NO_AUTH", "").lower() in {"1", "true", "yes"}
    )
    redact_l3_logs: bool = field(
        default_factory=lambda: os.environ.get("BLACK_ICE_REDACT_L3_LOGS", "true").lower() not in {"0", "false", "no"}
    )
    allow_raw_readonly_shell: bool = field(
        default_factory=lambda: os.environ.get("BLACK_ICE_ALLOW_RAW_READONLY", "").lower() in {"1", "true", "yes"}
    )
    master_key: str = field(default_factory=lambda: os.environ.get("BLACK_ICE_MASTER_KEY", ""))
    secrets_file: Path | None = None

    mode: str = field(default_factory=lambda: os.environ.get("BLACK_ICE_MODE", "shadow"))
    openrouter_api_key: str = field(default_factory=lambda: os.environ.get("OPENROUTER_API_KEY", ""))
    openrouter_base_url: str = field(default_factory=lambda: os.environ.get("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"))

    daily_budget_usd: float = field(default_factory=lambda: float(os.environ.get("DAILY_BUDGET_USD", "2.0")))
    admin_password: str = field(default_factory=lambda: os.environ.get("BLACK_ICE_ADMIN_PASSWORD", ""))
    ingest_token: str = field(default_factory=lambda: os.environ.get("BLACK_ICE_INGEST_TOKEN", ""))
    approval_hmac_secret: str = field(default_factory=lambda: os.environ.get("BLACK_ICE_HMAC_SECRET", ""))

    tg_bot_token: str = field(default_factory=lambda: os.environ.get("TG_BOT_TOKEN", ""))
    tg_admin_chat_id: str = field(default_factory=lambda: os.environ.get("TG_ADMIN_CHAT_ID", ""))

    collector_interval_sec: int = field(default_factory=lambda: int(os.environ.get("COLLECTOR_INTERVAL_SEC", "20")))
    l1_interval_sec: int = field(default_factory=lambda: int(os.environ.get("L1_INTERVAL_SEC", "30")))
    l2_quiet_audit_cycles: int = field(default_factory=lambda: int(os.environ.get("L2_QUIET_AUDIT_CYCLES", "20")))

    def __post_init__(self) -> None:
        if self.secrets_file is None:
            env_sf = os.environ.get("BLACK_ICE_SECRETS_FILE", "").strip()
            self.secrets_file = Path(env_sf) if env_sf else (self.data_dir / "secrets.enc")

    @property
    def is_loopback_host(self) -> bool:
        return (self.host or "").strip().lower() in {"127.0.0.1", "localhost", "::1"}

    @property
    def openrouter_enabled(self) -> bool:
        return bool((self.openrouter_api_key or "").strip())

    def load_nodes(self) -> list[dict[str, Any]]:
        if not self.nodes_file.exists():
            return []
        try:
            data = json.loads(self.nodes_file.read_text(encoding="utf-8"))
            return data.get("nodes", []) if isinstance(data, dict) else []
        except Exception:
            return []

    def save_nodes(self, nodes: list[dict[str, Any]]) -> None:
        self.nodes_file.parent.mkdir(parents=True, exist_ok=True)
        self.nodes_file.write_text(json.dumps({"nodes": nodes}, ensure_ascii=False, indent=2), encoding="utf-8")
