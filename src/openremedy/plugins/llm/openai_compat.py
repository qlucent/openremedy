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
        timeout_seconds: float = 120.0,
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

    def chat(
        self,
        messages: list[dict[str, Any]],
        model: str | None = None,
        temperature: float = 0.0,
    ) -> str:
        chosen_model = model or self.default_model
        payload = {
            "model": chosen_model,
            "messages": messages,
            "temperature": temperature,
        }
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
            resp.raise_for_status()
            data = resp.json()
        return str(data["choices"][0]["message"]["content"])
