"""Azure OpenAI client (chat + embeddings) with budgets, JSON output and keyless auth.

When AZURE_OPENAI_ENDPOINT is not set, `enabled` is False and every agent falls back to its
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


class LLMClient:
    def __init__(self, settings: Settings, budget: Budget | None = None):
        self.settings = settings
        self.budget = budget or Budget(settings.max_llm_calls, settings.max_tokens_per_scan)

    @property
    def enabled(self) -> bool:
        return self.settings.llm_enabled

    def _client(self):
        s = self.settings
        return _azure_client(s.azure_openai_endpoint, s.azure_openai_api_key, s.azure_openai_api_version, s.azure_client_id)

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
                model=self.settings.azure_openai_chat_deployment,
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
        if not self.enabled or not texts:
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
