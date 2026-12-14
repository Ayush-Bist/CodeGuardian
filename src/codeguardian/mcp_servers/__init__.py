"""MCP tool servers (Model Context Protocol, streamable HTTP): repo-mcp, analysis-mcp, github-mcp, report-mcp."""

from __future__ import annotations

from typing import Any, Callable

SERVERS = {
    "repo": ("codeguardian.tools.repo_tools", "repo-mcp", "Repository access: clone, list, read, search, hash."),
    "analysis": ("codeguardian.tools.analysis_tools", "analysis-mcp",
                 "Static analysis (built-in rules, Semgrep, Bandit, pip-audit, Gitleaks, Ruff) -> normalised JSON."),
    "github": ("codeguardian.tools.github_tools", "github-mcp", "GitHub PR files/diff, check runs, reviews, comments."),
    "report": ("codeguardian.tools.report_tools", "report-mcp", "Report storage: save, get, list."),
}


def load_tools(server: str) -> dict[str, Callable[..., Any]]:
    import importlib

    module_path = SERVERS[server][0]
    return importlib.import_module(module_path).TOOLS


def build_server(server: str):
    """Create an MCP server exposing a tool registry. Works with mcp v2 (MCPServer) and v1 (FastMCP)."""
    _, name, description = SERVERS[server]
    try:
        from mcp.server.mcpserver import MCPServer  # mcp >= 2

        mcp_server = MCPServer(name, description=description)
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP

        mcp_server = FastMCP(name, instructions=description)
    for tool_name, fn in load_tools(server).items():
        mcp_server.add_tool(fn, name=tool_name, description=(fn.__doc__ or tool_name).strip().splitlines()[0])
    return mcp_server


def build_http_app(server: str):
    """Streamable-HTTP ASGI app (stateless, JSON responses) for horizontal scaling on Container Apps."""
    mcp_server = build_server(server)
    try:
        from mcp.server.transport_security import TransportSecuritySettings

        # Ingress is internal-only inside the Container Apps environment; Host headers are service names.
        security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    except Exception:  # pragma: no cover - older SDKs
        security = None
    try:
        return mcp_server.streamable_http_app(stateless_http=True, json_response=True, transport_security=security)
    except TypeError:  # mcp 1.x reads these from settings
        mcp_server.settings.stateless_http = True
        mcp_server.settings.json_response = True
        if security is not None:
            mcp_server.settings.transport_security = security
        return mcp_server.streamable_http_app()


def serve(server: str, host: str = "0.0.0.0", port: int = 8100) -> None:
    import uvicorn

    uvicorn.run(build_http_app(server), host=host, port=port)
