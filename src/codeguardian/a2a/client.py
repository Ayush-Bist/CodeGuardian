"""A2A client used by the Orchestrator. Remote over HTTP when A2A_URL_<AGENT> is set, else in-process."""

from __future__ import annotations

import importlib
import logging
import time
from typing import Any

import httpx

from ..config import Settings
from .protocol import A2ARequest, A2AResponse, AgentCard, TaskParams

log = logging.getLogger(__name__)

AGENT_MODULES = {
    "repo_scanner": "codeguardian.agents.repo_scanner",
    "code_validation": "codeguardian.agents.code_validation",
    "report_generator": "codeguardian.agents.report_generator",
    "report_validation": "codeguardian.agents.report_validation",
    "pr_gate": "codeguardian.agents.pr_gate",
}


class AgentCallError(RuntimeError):
    pass


class A2AClient:
    def __init__(self, settings: Settings, retries: int = 2):
        self.settings = settings
        self.retries = retries

    def _module(self, agent: str):
        return importlib.import_module(AGENT_MODULES[agent])

    def card(self, agent: str) -> AgentCard:
        url = self.settings.agent_urls.get(agent)
        if not url:
            return self._module(agent).CARD
        resp = httpx.get(f"{url}/.well-known/agent.json", timeout=10)
        resp.raise_for_status()
        return AgentCard.model_validate(resp.json())

    def call(self, agent: str, skill: str, payload: dict[str, Any], scan_id: str | None = None) -> dict[str, Any]:
        request = A2ARequest(params=TaskParams(skill=skill, input=payload, scan_id=scan_id))
        url = self.settings.agent_urls.get(agent)
        if url:
            response = self._remote(url, request)
        else:
            from .server import execute

            module = self._module(agent)
            response = execute(module.CARD, module.HANDLERS, request)
        if response.error:
            raise AgentCallError(f"{agent}.{skill}: {response.error.message}")
        if response.result is None or response.result.status != "completed":
            raise AgentCallError(f"{agent}.{skill} failed: {response.result.error if response.result else 'no result'}")
        return response.result.output

    def _remote(self, url: str, request: A2ARequest) -> A2AResponse:
        headers = {"Authorization": f"Bearer {self.settings.a2a_shared_token}"} if self.settings.a2a_shared_token else {}
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                resp = httpx.post(f"{url}/a2a", json=request.model_dump(mode="json"), headers=headers,
                                  timeout=self.settings.agent_timeout_s)
                if resp.status_code in (429, 502, 503, 504):
                    raise httpx.HTTPStatusError("retryable", request=resp.request, response=resp)
                resp.raise_for_status()
                return A2AResponse.model_validate(resp.json())
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                last = exc
                if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code not in (429, 502, 503, 504):
                    break
                time.sleep(min(2 ** attempt, 8))
        raise AgentCallError(f"A2A call to {url} failed: {last}")
