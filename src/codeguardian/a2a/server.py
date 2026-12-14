"""Turn an agent (card + skill handlers) into a FastAPI A2A service."""

from __future__ import annotations

import hmac
import logging
from typing import Any, Callable

from fastapi import FastAPI, Header, HTTPException

from ..config import get_settings
from ..security import configure_logging
from ..telemetry import setup_telemetry, span
from .protocol import A2ARequest, A2AResponse, AgentCard, RPCError, TaskResult

log = logging.getLogger(__name__)
Handler = Callable[[dict[str, Any]], dict[str, Any]]


def execute(card: AgentCard, handlers: dict[str, Handler], request: A2ARequest) -> A2AResponse:
    params = request.params
    handler = handlers.get(params.skill)
    if handler is None:
        return A2AResponse(id=request.id, error=RPCError(code=-32601, message=f"unknown skill {params.skill}"))
    with span("a2a.task", agent=card.name, skill=params.skill, scan_id=params.scan_id):
        try:
            output = handler(params.input)
            result = TaskResult(task_id=params.task_id, status="completed", output=output)
        except Exception as exc:
            log.exception("agent %s skill %s failed", card.name, params.skill)
            result = TaskResult(task_id=params.task_id, status="failed", error=f"{type(exc).__name__}: {exc}"[:1000])
    return A2AResponse(id=request.id, result=result)


def create_agent_app(card: AgentCard, handlers: dict[str, Handler]) -> FastAPI:
    settings = get_settings()
    configure_logging()
    setup_telemetry(card.name, settings.appinsights_connection_string)
    app = FastAPI(title=card.name, description=card.description, version=card.version)

    @app.get("/.well-known/agent.json", response_model=AgentCard)
    def agent_card() -> AgentCard:
        return card

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "agent": card.name}

    @app.post("/a2a", response_model=A2AResponse)
    def a2a(request: A2ARequest, authorization: str | None = Header(default=None)) -> A2AResponse:
        token = get_settings().a2a_shared_token
        if token and not hmac.compare_digest(authorization or "", f"Bearer {token}"):
            raise HTTPException(status_code=401, detail="invalid A2A credentials")
        return execute(card, handlers, request)

    return app
