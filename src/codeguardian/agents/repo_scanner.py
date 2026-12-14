"""Repo Scanner Agent - scan_files / scan_diff: static analysis + LLM + RAG.

Static analysers provide high-precision candidates. When Azure OpenAI is configured, the LLM reviews
each file (delimited as untrusted data, secrets masked) with RAG guidance and may add findings - but
every LLM finding must be grounded: real file, real line, verbatim snippet. Ungrounded output is dropped."""

from __future__ import annotations

import logging
from typing import Any

from .. import runtime
from ..a2a.protocol import AgentCard, AgentSkill
from ..schema import CWE_RE, Category, Severity
from ..security import UNTRUSTED_DATA_POLICY, mask_secrets, wrap_untrusted
from .common import SourceCache, agent_llm, coerce_enum, locate_snippet

log = logging.getLogger(__name__)

CARD = AgentCard(
    name="repo-scanner-agent",
    description="Scans repository files (full scan) or PR changes (diff scan) with static analysis, LLM review and RAG.",
    skills=[
        AgentSkill(id="scan_files", name="Scan files", description="Scan a group of files in a cloned repository.",
                   input_keys=["scan_id", "repo_path", "files"]),
        AgentSkill(id="scan_diff", name="Scan diff", description="Scan changed + affected files; mark findings outside the diff as pre-existing.",
                   input_keys=["scan_id", "repo_path", "files", "changed_lines"]),
    ],
)

SYSTEM_PROMPT = (
    "You are the Repo Scanner Agent of CodeGuardian AI, an expert application-security code reviewer. "
    + UNTRUSTED_DATA_POLICY
    + ' Respond only with JSON: {"findings": [{"title": str, "line": int, "snippet": str (verbatim code from '
    'that line), "cwe": "CWE-<n>", "severity": "critical|major|minor|info", "category": '
    '"vulnerability|bug|error|code_smell|secret", "description": str, "fix": str, "confidence": 0..1}]}. '
    "Report only concrete, exploitable vulnerabilities or clear bugs. Do not repeat issues already reported by "
    'static analysis. Return {"findings": []} when nothing qualifies.'
)

SEVERITIES = {s.value for s in Severity}
CATEGORIES = {c.value for c in Category}


def _rag_context(language: str, static_titles: list[str]) -> str:
    query = f"{language} secure coding " + " ".join(static_titles[:5])
    hits = runtime.knowledge_index().search(query, top_k=4, language=language)
    return "\n".join(f"- [{h.chunk.id}] {h.chunk.title}: {h.chunk.content[:400]}" for h in hits)


def ground_llm_finding(raw: dict[str, Any], path: str, lines: list[str]) -> dict[str, Any] | None:
    """Accept an LLM finding only if its evidence is real. Returns a normalised finding dict or None."""
    try:
        line = int(raw.get("line", 0))
    except (TypeError, ValueError):
        return None
    snippet = str(raw.get("snippet") or "").strip()
    if not snippet or not raw.get("title"):
        return None
    located = locate_snippet(lines, line, snippet)
    if located is None:
        return None
    cwe = str(raw.get("cwe") or "").upper().strip()
    return {
        "rule_id": f"llm:{cwe or 'general'}",
        "title": str(raw["title"])[:160],
        "description": str(raw.get("description") or raw["title"])[:1000],
        "category": coerce_enum(raw.get("category"), CATEGORIES, "vulnerability"),
        "severity": coerce_enum(raw.get("severity"), SEVERITIES, "minor"),
        "cwe": cwe if CWE_RE.match(cwe) else None,
        "owasp": None,
        "fix": str(raw.get("fix") or "")[:1000],
        "tool": "llm",
        "confidence": min(max(float(raw.get("confidence") or 0.5), 0.0), 0.75),
        "evidence": {"file_path": path, "line_start": located, "line_end": located,
                     "snippet": lines[located - 1].strip()[:400]},
    }


def _llm_review(repo_path: str, files: list[str], static: list[dict], languages: dict[str, str]) -> tuple[list[dict], dict]:
    llm = agent_llm()
    if not llm.enabled:
        return [], {"llm": "disabled"}
    source = SourceCache(repo_path)
    out: list[dict] = []
    dropped = 0
    for path in files:
        if languages.get(path) in (None, "json", "requirements"):
            continue
        lines = source.lines(path)
        if not lines:
            continue
        already = [f for f in static if f["evidence"]["file_path"] == path]
        already_txt = "\n".join(f"- line {f['evidence']['line_start']}: {f['title']}" for f in already) or "- none"
        masked = mask_secrets("\n".join(lines))
        user = (
            f"File: {path} (language: {languages.get(path)})\n"
            f"Static analysis already reported:\n{already_txt}\n\n"
            f"Relevant security guidance (trusted):\n{_rag_context(languages.get(path, 'any'), [f['title'] for f in already])}\n\n"
            f"{wrap_untrusted(path, masked)}"
        )
        data = llm.chat_json(SYSTEM_PROMPT, user)
        if data is None:
            continue
        masked_lines = masked.splitlines()
        for raw in data.get("findings", [])[:20]:
            grounded = ground_llm_finding(raw, path, masked_lines)
            if grounded is None:
                dropped += 1
                continue
            grounded["evidence"]["snippet"] = lines[grounded["evidence"]["line_start"] - 1].strip()[:400]
            out.append(grounded)
    log.info("LLM review: %d grounded findings, %d dropped as ungrounded", len(out), dropped)
    return out, {**llm.budget.snapshot(), "ungrounded_dropped": dropped}


def scan_files(inp: dict[str, Any]) -> dict[str, Any]:
    repo_path, files = inp["repo_path"], list(inp.get("files") or [])
    tools = runtime.tool_client()
    result = tools.call("analysis", "run_static_analysis", repo_path=repo_path, files=files)
    findings = result["findings"]
    languages = inp.get("languages") or {}
    llm_findings, llm_stats = _llm_review(repo_path, files, findings, languages)
    tools_run = list(result["tools_run"]) + (["llm"] if llm_findings or llm_stats.get("llm_calls") else [])
    return {"findings": findings + llm_findings, "tools_run": tools_run, "errors": result.get("errors", []),
            "llm": llm_stats, "files": len(files)}


def scan_diff(inp: dict[str, Any]) -> dict[str, Any]:
    out = scan_files(inp)
    changed: dict[str, list[list[int]] | None] = inp.get("changed_lines") or {}
    for f in out["findings"]:
        path, line = f["evidence"]["file_path"], f["evidence"]["line_start"]
        if path not in changed:
            f["pre_existing"] = True  # affected (importing) file, not edited in this PR
            continue
        ranges = changed[path]
        if ranges is None:
            continue  # new file: everything is in the diff
        f["pre_existing"] = not any(start - 2 <= line <= end + 2 for start, end in ranges)
    return out


HANDLERS = {"scan_files": scan_files, "scan_diff": scan_diff}


def create_app():
    from ..a2a.server import create_agent_app

    return create_agent_app(CARD, HANDLERS)

