"""A2A message models (JSON-RPC 2.0)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from ..schema import new_id

PROTOCOL_VERSION = "codeguardian-a2a/1.0"


class AgentSkill(BaseModel):
    id: str
    name: str
    description: str
    input_keys: list[str] = Field(default_factory=list)


class AgentCard(BaseModel):
    name: str
    description: str
    version: str = "0.1.0"
    protocol: str = PROTOCOL_VERSION
    url: str | None = None
    skills: list[AgentSkill]
    capabilities: dict[str, Any] = Field(default_factory=lambda: {"streaming": False, "stateless": True})
    authentication: dict[str, Any] = Field(default_factory=lambda: {"schemes": ["bearer"], "internal_only": True})


class TaskParams(BaseModel):
    skill: str
    input: dict[str, Any] = Field(default_factory=dict)
    scan_id: str | None = None
    task_id: str = Field(default_factory=lambda: new_id("t_"))


class A2ARequest(BaseModel):
    jsonrpc: Literal["2.0"] = "2.0"
    id: str = Field(default_factory=lambda: new_id("r_"))
    method: Literal["tasks/send"] = "tasks/send"
    params: TaskParams


class TaskResult(BaseModel):
    task_id: str
    status: Literal["completed", "failed"]
    output: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class RPCError(BaseModel):
    code: int
    message: str


class A2AResponse(BaseModel):
    jsonrpc: Literal["2.0"] = "2.0"
    id: str
    result: TaskResult | None = None
    error: RPCError | None = None
