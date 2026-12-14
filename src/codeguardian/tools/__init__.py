"""Tool implementations exposed by the MCP servers (repo, analysis, github, report).

Each module defines plain, JSON-in / JSON-out functions plus a ``TOOLS`` registry. The MCP servers
wrap the registries; the ToolClient calls them in-process when no MCP URL is configured."""
