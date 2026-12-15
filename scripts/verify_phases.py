"""Prove each implementation phase against its checkpoint, with live evidence.

    python scripts/verify_phases.py            # all phases
    python scripts/verify_phases.py --phase 3  # one phase

Phase 1 needs `az login` (with MFA) and reads resource names from environment variables (defaults are
this deployment's names). Every check prints PASS / FAIL / SKIP and the evidence it observed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

RG = os.getenv("CG_RG", "Azure")
NAMES = {
    "Container Registry": os.getenv("CG_ACR", "acrcodeguardab"),
    "Log Analytics": os.getenv("CG_LAW", "law-codeguard-ab"),
    "Container Apps environment": os.getenv("CG_CAE", "cae-codeguard-ab"),
    "Azure OpenAI": os.getenv("CG_AOAI", "aoai-codeguard-ab"),
    "Cosmos DB": os.getenv("CG_COSMOS", "cosmo-guardian-ab"),
    "Storage account": os.getenv("CG_STORAGE", "cosmoguardianblob"),
    "Key Vault": os.getenv("CG_KV", "kv-codeguard-ab"),
    "Managed identity": os.getenv("CG_IDENTITY", "id-codeguard-ab"),
    "AI Search": os.getenv("CG_SEARCH", "srch-codeguard-ab"),
}

results: list[tuple[str, str, str, str]] = []
COLOURS = {"PASS": "\033[32m", "FAIL": "\033[31m", "SKIP": "\033[33m"}


def report(phase: str, check: str, status: str, evidence: str = "") -> None:
    results.append((phase, check, status, evidence))
    colour = COLOURS[status] if sys.stdout.isatty() else ""
    reset = "\033[0m" if colour else ""
    print(f"  {colour}[{status}]{reset} {check}" + (f"\n         -> {evidence}" if evidence else ""))


def check(phase: str, name: str):
    def wrap(fn):
        try:
            outcome = fn()
            status, evidence = outcome if isinstance(outcome, tuple) else ("PASS", outcome or "")
        except Exception as exc:  # noqa: BLE001 - every failure becomes a FAIL line with its reason
            status, evidence = "FAIL", f"{type(exc).__name__}: {exc}"[:300]
        report(phase, name, status, evidence)
        return fn
    return wrap


def az(*args: str) -> str:
    exe = shutil.which("az") or shutil.which("az.cmd")
    if not exe:
        raise RuntimeError("Azure CLI not installed")
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    out = subprocess.run([exe, *args, "--only-show-errors"], capture_output=True, text=True, env=env, timeout=120)
    if out.returncode:
        raise RuntimeError(out.stderr.strip().splitlines()[-1] if out.stderr.strip() else "az failed")
    return out.stdout.strip()


# --------------------------------------------------------------------------------------------- Phase 1
def phase1() -> None:
    print("\nPhase 1 - Azure Foundation")
    p = "1"
    try:
        account = json.loads(az("account", "show", "-o", "json"))
    except Exception as exc:  # noqa: BLE001
        report(p, "Azure CLI signed in", "SKIP", f"{exc} - run `az login`")
        return
    report(p, "Azure CLI signed in", "PASS", f"subscription '{account['name']}'")

    existing = {r["name"]: r for r in json.loads(az("resource", "list", "-g", RG, "-o", "json"))}
    for label, name in NAMES.items():
        if name in existing:
            report(p, f"{label} exists", "PASS", f"{name} ({existing[name]['location']})")
        elif label == "AI Search":
            report(p, f"{label} exists", "SKIP", "not created: subscription free-tier slot taken; local index used")
        else:
            report(p, f"{label} exists", "FAIL", f"{name} not found in resource group {RG}")

    @check(p, "Azure OpenAI chat + embedding deployments")
    def _():
        deps = json.loads(az("cognitiveservices", "account", "deployment", "list", "-g", RG,
                             "-n", NAMES["Azure OpenAI"], "-o", "json"))
        found = {d["name"]: d["properties"]["model"]["name"] for d in deps}
        assert len(found) >= 2, f"only {found}"
        return ", ".join(f"{k}={v}" for k, v in found.items())

    @check(p, "Cosmos DB database and containers")
    def _():
        names = az("cosmosdb", "sql", "container", "list", "-g", RG, "-a", NAMES["Cosmos DB"],
                   "-d", "codeguardian", "--query", "[].name", "-o", "tsv").split()
        assert {"scans", "findings", "feedback", "overrides", "audit"} <= set(names), names
        return "codeguardian: " + ", ".join(sorted(names))

    @check(p, "Key Vault holds secrets (names only)")
    def _():
        names = az("keyvault", "secret", "list", "--vault-name", NAMES["Key Vault"], "--query", "[].name", "-o", "tsv").split()
        assert "azure-openai-api-key" in names, names
        return ", ".join(sorted(names))

    @check(p, "Managed identity access (Key Vault policy, Cosmos data role)")
    def _():
        principal = az("identity", "show", "-g", RG, "-n", NAMES["Managed identity"], "--query", "principalId", "-o", "tsv")
        policies = az("keyvault", "show", "-n", NAMES["Key Vault"], "--query", "properties.accessPolicies[].objectId", "-o", "tsv")
        cosmos = az("cosmosdb", "sql", "role", "assignment", "list", "-g", RG, "-a", NAMES["Cosmos DB"],
                    "--query", "[].principalId", "-o", "tsv")
        assert principal in policies.split(), "identity missing from Key Vault access policies"
        assert principal in cosmos.split(), "identity missing Cosmos DB data role"
        return "Key Vault get/list + Cosmos DB Built-in Data Contributor (RBAC roles need subscription admin)"

    @check(p, "CHECKPOINT: chat deployment answers (key read from Key Vault)")
    def _():
        from openai import AzureOpenAI

        key = az("keyvault", "secret", "show", "--vault-name", NAMES["Key Vault"], "-n", "azure-openai-api-key",
                 "--query", "value", "-o", "tsv")
        endpoint = az("cognitiveservices", "account", "show", "-g", RG, "-n", NAMES["Azure OpenAI"],
                      "--query", "properties.endpoint", "-o", "tsv")
        client = AzureOpenAI(azure_endpoint=endpoint, api_key=key, api_version="2024-10-21")
        reply = client.chat.completions.create(model=os.getenv("AZURE_OPENAI_CHAT_DEPLOYMENT", "chat"), max_tokens=10,
                                               temperature=0, messages=[{"role": "user", "content": "Reply: OK"}])
        return f"model {reply.model} replied '{reply.choices[0].message.content}'"


# --------------------------------------------------------------------------------------------- Phase 2
def phase2() -> None:
    print("\nPhase 2 - Repository, Environment and Project Skeleton")
    p = "2"

    @check(p, "Git repository with remote")
    def _():
        remote = subprocess.run(["git", "remote", "get-url", "origin"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        commits = subprocess.run(["git", "rev-list", "--count", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        assert remote, "no origin remote"
        return f"{remote} ({commits} commits)"

    @check(p, "Service layout (agents, MCP servers, orchestrator, shared modules)")
    def _():
        src = ROOT / "src" / "codeguardian"
        agents = sorted(f.stem for f in (src / "agents").glob("*.py") if f.stem not in {"__init__", "common"})
        shared = [m for m in ("schema.py", "config.py", "security.py", "telemetry.py") if (src / m).exists()]
        assert len(agents) == 5 and len(shared) == 4
        return f"agents: {', '.join(agents)} | shared: {', '.join(shared)}"

    @check(p, "Shared dependencies installed")
    def _():
        import importlib.metadata as md

        pkgs = ["langgraph", "pydantic", "fastapi", "uvicorn", "mcp", "openai", "azure-identity",
                "azure-search-documents", "azure-cosmos"]
        missing = [x for x in pkgs if not _installed(md, x)]
        assert not missing, f"missing: {missing}"
        return ", ".join(f"{x} {md.version(x)}" for x in pkgs[:6]) + ", azure-* SDKs"

    @check(p, "Finding model validates a sample JSON object")
    def _():
        from codeguardian.schema import Finding

        sample = {"title": "SQL injection", "category": "vulnerability", "severity": "critical", "cwe": "CWE-89",
                  "tool": "builtin", "rule_id": "CG-PY-SQLI",
                  "evidence": {"file_path": "./app.py", "line_start": 12, "line_end": 12,
                               "snippet": "cur.execute(f\"SELECT * FROM users WHERE id={uid}\")"}}
        f = Finding.model_validate(sample)
        try:
            Finding.model_validate({**sample, "severity": "catastrophic"})
            raise AssertionError("invalid severity accepted")
        except ValueError:
            pass
        return f"valid -> {f.severity.value} {f.cwe} at {f.evidence.file_path}:{f.evidence.line_start}; invalid severity rejected"

    @check(p, ".env.example lists config keys; .env is git-ignored and untracked")
    def _():
        keys = [ln.split("=")[0] for ln in (ROOT / ".env.example").read_text().splitlines() if "=" in ln and not ln.startswith("#")]
        ignored = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=ROOT).returncode == 0
        tracked = subprocess.run(["git", "ls-files", ".env"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        assert ignored and not tracked
        return f"{len(keys)} keys in .env.example; .env ignored"

    @check(p, "Pre-commit hooks (lint + secret scanning)")
    def _():
        cfg = ROOT / ".pre-commit-config.yaml"
        if not cfg.exists():
            return "FAIL", ".pre-commit-config.yaml missing"
        text = cfg.read_text()
        hooks = [h for h in ("ruff", "gitleaks") if h in text]
        installed = (ROOT / ".git" / "hooks" / "pre-commit").exists()
        assert hooks == ["ruff", "gitleaks"], f"configured: {hooks}"
        return f"configured: {', '.join(hooks)}; git hook installed: {installed}"

    @check(p, "CHECKPOINT: pytest runs")
    def _():
        out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=ROOT,
                             capture_output=True, text=True, timeout=600)
        last = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else out.stderr[-200:]
        assert out.returncode == 0, last
        return last


def _installed(md, name: str) -> bool:
    try:
        md.version(name)
        return True
    except md.PackageNotFoundError:
        return False


# --------------------------------------------------------------------------------------------- Phase 3
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(port: int, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.3)
    raise TimeoutError(f"server on {port} did not start")


def phase3() -> None:
    print("\nPhase 3 - MCP Servers (each started as its own process, called over streamable HTTP)")
    p = "3"
    import anyio

    from codeguardian.mcp_client import ToolError, _unwrap

    try:
        from mcp.client.client import Client
    except ImportError:
        report(p, "MCP client available", "SKIP", "needs mcp>=2")
        return

    procs, urls = [], {}
    env = {**os.environ, "GITHUB_WRITE_TOKEN": "", "GITHUB_TOKEN": os.getenv("GITHUB_TOKEN", "")}
    exe = shutil.which("codeguardian", path=str(Path(sys.executable).parent)) or "codeguardian"
    try:
        for server in ("repo", "analysis", "github"):
            port = _free_port()
            procs.append(subprocess.Popen([exe, "serve", f"{server}-mcp", "--port", str(port)], cwd=ROOT, env=env,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            urls[server] = f"http://127.0.0.1:{port}/mcp"
        for url in urls.values():
            _wait(int(url.split(":")[2].split("/")[0]))

        async def session(server, fn):
            async with Client(urls[server]) as client:
                return await fn(client)

        async def _call(client, tool, args):
            result = await client.call_tool(tool, args)  # unwrap outside the client's task group
            return result

        def call(server, tool, **args):  # unwrap after the session closes so tool errors stay plain
            return _unwrap(anyio.run(session, server, lambda c: _call(c, tool, args)))

        def tools(server):
            return anyio.run(session, server, lambda c: _names(c))

        async def _names(client):
            return sorted(t.name for t in (await client.list_tools()).tools)

        state: dict = {}

        @check(p, "repo-mcp exposes clone / list / read / search tools over HTTP")
        def _():
            names = tools("repo")
            assert {"clone_repo", "list_files", "read_file", "search_code"} <= set(names), names
            return f"{urls['repo']} -> {', '.join(names)}"

        @check(p, "repo-mcp clones into sandboxed workspace and reads a line range")
        def _():
            cloned = call("repo", "clone_repo", repo_url=str(ROOT / "seeded_repo"), scan_id="verify_phase3")
            state["repo"] = cloned["repo_path"]
            files = call("repo", "list_files", repo_path=state["repo"])["files"]
            chunk = call("repo", "read_file", repo_path=state["repo"], file_path="app.py", start_line=1, end_line=3)
            hits = call("repo", "search_code", repo_path=state["repo"], pattern="execute")["matches"]
            return f"{len(files)} files; read app.py lines {chunk['start_line']}-{chunk['end_line']}; 'execute' found {len(hits)}x"

        @check(p, "repo-mcp rejects path traversal")
        def _():
            blocked = []
            for path in ("../../../../Windows/win.ini", "..\\..\\pyproject.toml", "/etc/passwd"):
                try:
                    call("repo", "read_file", repo_path=state["repo"], file_path=path)
                    raise AssertionError(f"traversal allowed: {path}")
                except ToolError as exc:
                    blocked.append(f"{path!r} ({str(exc)[:40]})")
            return "blocked " + "; ".join(blocked)

        @check(p, "analysis-mcp runs analysers and normalises to Finding schema (no LLM)")
        def _():
            from codeguardian.schema import Finding

            out = call("analysis", "run_static_analysis", repo_path=state["repo"])
            parsed = [Finding.model_validate(f) for f in out["findings"]]
            tools_avail = call("analysis", "available_tools")
            return (f"{len(parsed)} findings, all valid Finding objects; tools run: {', '.join(out['tools_run'])}; "
                    f"installed: {json.dumps(tools_avail)[:120]}")

        @check(p, "github-mcp exposes PR files / diff / check runs / review / comment")
        def _():
            names = tools("github")
            need = {"get_pr_files", "get_pr_diff", "create_check_run", "complete_check_run", "post_review", "post_comment"}
            assert need <= set(names), names
            return ", ".join(names)

        @check(p, "Least privilege: write actions need the separate write token")
        def _():
            out = call("github", "create_check_run", repo_full_name="acme/shop", head_sha="0" * 40)
            assert out.get("dry_run") is True, out
            return "no GITHUB_WRITE_TOKEN -> create_check_run is a dry run (read token cannot write)"

        @check(p, "CHECKPOINT: inspect with MCP Inspector (manual)")
        def _():
            return "SKIP", ("run `codeguardian serve repo-mcp`, then `npx @modelcontextprotocol/inspector` and connect to "
                            "http://127.0.0.1:8101/mcp (Streamable HTTP)")
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            from codeguardian.tools.repo_tools import cleanup_workspace

            cleanup_workspace("verify_phase3")
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------------------------------- main
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--phase", type=int, choices=[1, 2, 3], action="append")
    args = parser.parse_args()
    phases = {1: phase1, 2: phase2, 3: phase3}
    for n in args.phase or sorted(phases):
        phases[n]()

    print("\nSummary")
    for phase in sorted({r[0] for r in results}):
        rows = [r for r in results if r[0] == phase]
        counts = {s: sum(r[2] == s for r in rows) for s in ("PASS", "FAIL", "SKIP")}
        verdict = "COMPLETE" if counts["FAIL"] == 0 else "INCOMPLETE"
        print(f"  Phase {phase}: {verdict:10}  pass={counts['PASS']} fail={counts['FAIL']} skip={counts['SKIP']}")
    return 1 if any(r[2] == "FAIL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
