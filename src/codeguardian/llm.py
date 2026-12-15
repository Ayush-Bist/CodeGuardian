"""LLM client (chat + embeddings) with budgets, JSON output and keyless auth.

Azure OpenAI is preferred. Without it, any OpenAI-compatible chat API (LLM_BASE_URL + LLM_API_KEY,
or just GROQ_API_KEY) serves chat; embeddings then stay local. With neither, `enabled` is False and
every agent falls back to its
deterministic path (static analysis + rules). Nothing in the pipeline depends on the LLM being up:
the LLM adds coverage and explanations, the code makes the decisions."""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from typing import Any

from .config import Settings
from .security import Budget, BudgetExceeded

log = logging.getLogger(__name__)


@lru_cache(maxsize=4)
def _azure_client(endpoint: str, api_key: str | None, api_version: str, client_id: str | None):
    from openai import AzureOpenAI

    if api_key:
        return AzureOpenAI(azure_endpoint=endpoint, api_key=api_key, api_version=api_version)
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider

    credential = DefaultAzureCredential(managed_identity_client_id=client_id) if client_id else DefaultAzureCredential()
    provider = get_bearer_token_provider(credential, "https://cognitiveservices.azure.com/.default")
    return AzureOpenAI(azure_endpoint=endpoint, azure_ad_token_provider=provider, api_version=api_version)


@lru_cache(maxsize=4)
def _compatible_client(base_url: str, api_key: str):
    from openai import OpenAI

    return OpenAI(base_url=base_url, api_key=api_key)


class LLMClient:
    def __init__(self, settings: Settings, budget: Budget | None = None):
        self.settings = settings
        self.budget = budget or Budget(settings.max_llm_calls, settings.max_tokens_per_scan)

    @property
    def enabled(self) -> bool:
        return self.settings.llm_enabled

    def _client(self):
        s = self.settings
        if s.llm_provider == "openai-compatible":
            return _compatible_client(s.llm_base_url, s.llm_api_key)
        return _azure_client(s.azure_openai_endpoint, s.azure_openai_api_key, s.azure_openai_api_version, s.azure_client_id)

    @property
    def chat_model(self) -> str:
        s = self.settings
        return s.llm_chat_model if s.llm_provider == "openai-compatible" else s.azure_openai_chat_deployment

    def chat_json(self, system: str, user: str, max_tokens: int = 1500) -> dict[str, Any] | None:
        """One JSON-mode completion. Returns None when disabled, over budget or on any failure."""
        if not self.enabled:
            return None
        try:
            self.budget.reserve_call()
        except BudgetExceeded as exc:
            log.warning("skipping LLM call: %s", exc)
            return None
        try:
            response = self._client().chat.completions.create(
                model=self.chat_model,
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                response_format={"type": "json_object"},
                temperature=0,
                max_tokens=max_tokens,
                timeout=120,
            )
            if response.usage:
                self.budget.charge(response.usage.total_tokens)
            content = response.choices[0].message.content or "{}"
            data = json.loads(content)
            return data if isinstance(data, dict) else None
        except Exception as exc:  # network, throttling (429), content filter, bad JSON
            log.warning("LLM call failed: %s", type(exc).__name__)
            return None

    def embed(self, texts: list[str]) -> list[list[float]] | None:
        if not self.settings.embeddings_enabled or not texts:
            return None
        try:
            response = self._client().embeddings.create(
                model=self.settings.azure_openai_embedding_deployment, input=texts, timeout=60
            )
            if response.usage:
                self.budget.charge(response.usage.total_tokens)
            return [item.embedding for item in response.data]
        except Exception as exc:
            log.warning("embedding call failed: %s", type(exc).__name__)
            return None
