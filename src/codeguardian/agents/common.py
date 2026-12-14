"""Helpers shared by agents: source access through repo-mcp and evidence matching."""

from __future__ import annotations

import re
from typing import Any

from .. import runtime
from ..config import get_settings
from ..llm import LLMClient
from ..security import Budget, mask_secrets

_WS = re.compile(r"\s+")


def normalise(text: str) -> str:
    return _WS.sub(" ", mask_secrets(text or "")).strip()


class SourceCache:
    """Per-invocation cache of file lines, read through repo-mcp (never from the agent's own disk)."""

    def __init__(self, repo_path: str):
        self.repo_path = repo_path
        self.tools = runtime.tool_client()
        self._cache: dict[str, list[str] | None] = {}

    def lines(self, file_path: str) -> list[str] | None:
        if file_path not in self._cache:
            try:
                content = self.tools.call("repo", "read_file", repo_path=self.repo_path, file_path=file_path)["content"]
                self._cache[file_path] = content.splitlines()
            except Exception:
                self._cache[file_path] = None
        return self._cache[file_path]


def locate_snippet(lines: list[str], line: int, snippet: str, window: int = 2) -> int | None:
    """Return the 1-based line where `snippet` appears within +-window of `line`, else None."""
    target = normalise(snippet)
    if not target:
        return line if 1 <= line <= len(lines) else None
    candidates = [line] + [line + d for k in range(1, window + 1) for d in (-k, k)]
    for n in candidates:
        if 1 <= n <= len(lines):
            actual = normalise(lines[n - 1])
            if actual and (target in actual or actual in target):
                return n
    return None


def agent_llm() -> LLMClient:
    s = get_settings()
    return LLMClient(s, Budget(s.llm_files_per_scan, s.max_tokens_per_scan))


def coerce_enum(value: Any, allowed: set[str], default: str) -> str:
    value = str(value or "").lower().strip()
    return value if value in allowed else default
