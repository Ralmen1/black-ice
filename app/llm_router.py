from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import httpx

from app.context_manager import estimate_tokens
from config import DEFAULT_AGENTS, Settings


@dataclass
class LLMResult:
    agent_id: str
    model: str
    parsed: dict[str, Any]
    raw_text: str
    prompt_tokens: int
    completion_tokens: int


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            obj = json.loads(text[start : end + 1])
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return None


MAX_TOKENS_BY_AGENT = {
    "L1": 1536,
    "L2": 2048,
    "L3": 6144,
    "overseer": 4096,
}


class OpenRouterDriver:
    """Live OpenRouter API driver."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def invoke(
        self,
        agent_id: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        model_override: str | None = None,
    ) -> LLMResult:
        if not self.settings.openrouter_api_key:
            raise RuntimeError("OpenRouter API key is not configured. Add it in Settings.")

        spec = DEFAULT_AGENTS[agent_id]
        model = (model_override or spec.model).strip()
        headers = {
            "Authorization": f"Bearer {self.settings.openrouter_api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://black-ice.local",
            "X-Title": "Black ICE",
        }
        max_toks = MAX_TOKENS_BY_AGENT.get(agent_id, 2048)
        base_payload: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "system", "content": system_prompt}, *messages],
            "temperature": 0.15,
            "max_tokens": max_toks,
        }
        payload = {
            **base_payload,
            "response_format": {"type": "json_object"},
            "reasoning": {"max_tokens": min(1024, max_toks // 3)},
        }
        with httpx.Client(timeout=75.0) as client:
            resp = client.post(f"{self.settings.openrouter_base_url}/chat/completions", headers=headers, json=payload)
            if resp.status_code == 400:
                resp = client.post(f"{self.settings.openrouter_base_url}/chat/completions", headers=headers, json=base_payload)
            if resp.status_code == 402:
                time.sleep(2)
                compact_payload = {
                    **base_payload,
                    "max_tokens": min(max_toks, 2560),
                    "response_format": {"type": "json_object"},
                    "reasoning": {"max_tokens": 768},
                }
                resp = client.post(f"{self.settings.openrouter_base_url}/chat/completions", headers=headers, json=compact_payload)
                if resp.status_code == 400:
                    compact_payload.pop("reasoning", None)
                    compact_payload.pop("response_format", None)
                    resp = client.post(f"{self.settings.openrouter_base_url}/chat/completions", headers=headers, json=compact_payload)
            if not resp.is_success:
                err_detail = f"HTTP {resp.status_code}"
                try:
                    err_json = resp.json()
                    msg = (err_json.get("error") or {}).get("message") or str(err_json)
                    err_detail = f"HTTP {resp.status_code}: {str(msg)[:240]}"
                except Exception:
                    err_detail = f"HTTP {resp.status_code}: {resp.text[:240]}"
                raise RuntimeError(f"OpenRouter {model} -> {err_detail}")
            data = resp.json()

        msg_obj = data["choices"][0]["message"]
        msg_content = msg_obj.get("content") or ""
        if isinstance(msg_content, list):
            msg_content = "\n".join(str(part.get("text", "")) for part in msg_content if isinstance(part, dict))
        choice = str(msg_content).strip()

        if not choice:
            reasoning_txt = str(msg_obj.get("reasoning") or "").strip()
            extracted = _extract_json_object(reasoning_txt) if reasoning_txt else None
            if extracted:
                choice = json.dumps(extracted, ensure_ascii=False)
            else:
                retry_payload = {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        *messages[-4:],
                        {"role": "user", "content": "Return only the final JSON object without extra reasoning."},
                    ],
                    "temperature": 0.1,
                    "max_tokens": 2048,
                    "reasoning": {"effort": "none"},
                }
                with httpx.Client(timeout=45.0) as client:
                    r2 = client.post(f"{self.settings.openrouter_base_url}/chat/completions", headers=headers, json=retry_payload)
                    if r2.status_code == 400:
                        retry_payload.pop("reasoning", None)
                        r2 = client.post(f"{self.settings.openrouter_base_url}/chat/completions", headers=headers, json=retry_payload)
                    if r2.is_success:
                        d2 = r2.json()
                        c2 = d2["choices"][0]["message"].get("content") or ""
                        choice = str(c2).strip()
            if not choice:
                raise RuntimeError(f"OpenRouter {model} returned empty content (finish_reason={data['choices'][0].get('finish_reason')})")

        usage = data.get("usage") or {}
        p_toks = int(usage.get("prompt_tokens") or estimate_tokens(system_prompt))
        c_toks = int(usage.get("completion_tokens") or estimate_tokens(choice))
        parsed = _extract_json_object(choice) or {"action": "chat", "to": "group", "message": choice}
        return LLMResult(
            agent_id=agent_id,
            model=model,
            parsed=parsed,
            raw_text=choice,
            prompt_tokens=p_toks,
            completion_tokens=c_toks,
        )
