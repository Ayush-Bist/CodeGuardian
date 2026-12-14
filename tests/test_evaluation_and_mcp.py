import anyio
import pytest

from codeguardian.evaluation import FP_TARGET, RECALL_TARGET, evaluate


def test_seeded_repository_meets_quality_targets():
    result = evaluate()
    assert result.recall >= RECALL_TARGET, result.missed
    assert result.false_positive_rate <= FP_TARGET, result.false_positives


def test_mcp_server_exposes_tools_over_protocol(workspace_repo):
    """Exercise analysis-mcp through a real MCP client session (in-memory transport)."""
    try:
        from mcp.client.client import Client
    except ImportError:
        pytest.skip("in-memory MCP client requires mcp>=2")
    from codeguardian.mcp_client import _unwrap
    from codeguardian.mcp_servers import build_server

    async def run():
        async with Client(build_server("analysis")) as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            assert {"run_static_analysis", "available_tools"} <= tools
            result = _unwrap(await client.call_tool("run_static_analysis",
                                                    {"repo_path": workspace_repo, "files": ["auth.py"]}))
            return result

    result = anyio.run(run)
    assert result["findings"][0]["cwe"] == "CWE-347"
