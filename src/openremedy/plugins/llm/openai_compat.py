"""OpenAI-compatible LLM plugin supporting local vLLM, SGLang, Ollama, LiteLLM, and cloud APIs."""

from __future__ import annotations

import os
from typing import Any

import httpx


class OpenAICompatLLM:
    name = "openai_compat"

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        default_model: str | None = None,
        timeout_seconds: float = 180.0,
        reasoning_effort: str | None = None,
        json_mode: bool = True,
    ) -> None:
        self.base_url = (
            base_url
            or os.getenv("OPENREMEDY_LLM_BASE_URL")
            or "http://localhost:8000/v1"
        ).rstrip("/")
        self.api_key = (
            api_key
            or os.getenv("OPENREMEDY_LLM_API_KEY")
            or os.getenv("OPENAI_API_KEY")
            or "local-no-key"
        )
        self.default_model = (
            default_model
            or os.getenv("OPENREMEDY_LLM_MODEL")
            or "Qwen/Qwen3-Coder-30B-A3B-Instruct"
        )
        self.timeout_seconds = timeout_seconds
        self.reasoning_effort = reasoning_effort or os.getenv("OPENREMEDY_LLM_REASONING_EFFORT")
        self.json_mode = json_mode

    def chat(
        self,
        messages: list[dict[str, Any]],
        model: str | None = None,
        temperature: float = 0.0,
    ) -> str:
        chosen_model = model or self.default_model
        payload: dict[str, Any] = {
            "model": chosen_model,
            "messages": messages,
            "temperature": temperature,
        }
        if self.reasoning_effort:
            payload["reasoning_effort"] = self.reasoning_effort
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        with httpx.Client(timeout=self.timeout_seconds) as client:
            resp = client.post(
                f"{self.base_url}/chat/completions",
                headers=headers,
                json=payload,
            )
            # Fall back gracefully if an OpenAI-compatible server rejects response_format/reasoning_effort
            if resp.status_code in {400, 422} and (self.json_mode or self.reasoning_effort):
                payload.pop("response_format", None)
                payload.pop("reasoning_effort", None)
                resp = client.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                )
            resp.raise_for_status()
            data = resp.json()
        return str(data["choices"][0]["message"].get("content") or "")
