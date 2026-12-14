"""ToolClient - how agents reach MCP tools.

With ``MCP_URL_<SERVER>`` set, calls go over MCP streamable HTTP to that server; otherwise the tool
function is invoked in-process (local development, tests, single-container mode). Agents never import
tool modules directly, so the same agent code runs in both topologies."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from .config import Settings
from .telemetry import span

log = logging.getLogger(__name__)


class ToolError(RuntimeError):
    pass


def _unwrap(result: Any) -> Any:
    is_error = getattr(result, "is_error", None)
    if is_error is None:
        is_error = getattr(result, "isError", False)
    content = getattr(result, "content", None) or []
    text = "\n".join(getattr(c, "text", "") for c in content if getattr(c, "text", None))
    if is_error:
        raise ToolError(text or "MCP tool error")
    structured = getattr(result, "structured_content", None)
    if structured is None:
        structured = getattr(result, "structuredContent", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured) == {"result"}:
            return structured["result"]
        return structured
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text


async def _call_remote(url: str, tool: str, args: dict[str, Any], timeout: float) -> Any:
    try:
        from mcp.client.client import Client  # mcp >= 2
    except ImportError:
        Client = None
    if Client is not None:
        async with Client(url, read_timeout_seconds=timeout) as client:
            return _unwrap(await client.call_tool(tool, args))
    from datetime import timedelta

    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async with streamablehttp_client(url) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return _unwrap(await session.call_tool(tool, args, read_timeout_seconds=timedelta(seconds=timeout)))


class ToolClient:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._local: dict[str, dict[str, Any]] = {}

    def _local_tools(self, server: str) -> dict[str, Any]:
        if server not in self._local:
            from .mcp_servers import load_tools

            self._local[server] = load_tools(server)
        return self._local[server]

    def call(self, server: str, tool: str, **kwargs: Any) -> Any:
        url = self.settings.mcp_urls.get(server)
        with span("mcp.call_tool", server=server, tool=tool, remote=bool(url)):
            if not url:
                fn = self._local_tools(server).get(tool)
                if fn is None:
                    raise ToolError(f"unknown tool {server}.{tool}")
                return fn(**kwargs)
            args = {k: v for k, v in kwargs.items() if v is not None}
            coro = _call_remote(f"{url}/mcp", tool, args, float(self.settings.tool_timeout_s))
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return asyncio.run(coro)
            # Called from inside an event loop: run on a private loop in a worker thread.
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(asyncio.run, coro).result()
