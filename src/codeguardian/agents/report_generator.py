"""Report Generator Agent - build_report (group, dedupe, explain with RAG citations) and render_report
(HTML / PDF / JSON stored through report-mcp)."""

from __future__ import annotations

import base64
import logging
import re
from typing import Any

from .. import runtime
from ..a2a.protocol import AgentCard, AgentSkill
from ..config import get_settings
from ..rag.chunker import cwe_catalog
from ..reporting.render import RENDERERS
from ..schema import (
    Category,
    Citation,
    Finding,
    FindingStatus,
    Report,
    ReportDefect,
    ScanMode,
    dump,
    severity_counts,
)
from ..security import mask_secrets
from .common import agent_llm

log = logging.getLogger(__name__)

CARD = AgentCard(
    name="report-generator-agent",
    description="Groups, deduplicates and explains confirmed findings with RAG citations; renders HTML/PDF/JSON.",
    skills=[
        AgentSkill(id="build_report", name="Build report", description="Build a structured report from confirmed findings.",
                   input_keys=["scan_id", "repo", "branch", "mode", "findings", "defects"]),
        AgentSkill(id="render_report", name="Render report", description="Render and store HTML, PDF and JSON.",
                   input_keys=["report"]),
    ],
)

UNRECOVERABLE = {"unknown_path", "line_out_of_range", "evidence_mismatch", "unknown_cwe", "not_confirmed"}
CATEGORY_ORDER = ["secret", "vulnerability", "dependency", "error", "bug", "code_smell"]
EXPLAIN_PROMPT = (
    "You explain security findings to developers. Use ONLY the provided guidance excerpts and the code line. "
    "Do not invent CVEs, file paths or line numbers. Respond with JSON: "
    '{"explanation": "2-3 sentences: what the issue is, why it is exploitable here, impact"}'
)


def _merge(findings: list[Finding]) -> list[Finding]:
    """Collapse the same issue reported by several tools at the same place."""
    merged: dict[str, Finding] = {}
    for f in findings:
        key = f.dedupe_key
        tools = set(f.tools or [f.tool])
        if key not in merged:
            f.tools = sorted(tools)
            merged[key] = f
            continue
        keep = merged[key]
        winner = f if (f.severity.rank, f.tool != "llm") > (keep.severity.rank, keep.tool != "llm") else keep
        winner.tools = sorted(set(keep.tools) | tools)
        winner.confidence = max(keep.confidence, f.confidence)
        winner.fix = winner.fix or keep.fix or f.fix
        merged[key] = winner
    return _merge_same_line(list(merged.values()))


def _merge_same_line(findings: list[Finding]) -> list[Finding]:
    """Different tools label one defect with different CWEs (CWE-89 vs CWE-704 for the same SQL string).
    Findings on the same file and line collapse into one: the curated built-in rule wins, otherwise the
    most severe and confident finding; every tool that flagged the line is kept in `tools`."""
    groups: dict[tuple[str, int], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.evidence.file_path, f.evidence.line_start), []).append(f)
    out = []
    for group in groups.values():
        primary = max(group, key=lambda f: (f.tool == "builtin", f.tool != "llm", f.severity.rank, f.confidence))
        primary.tools = sorted({t for f in group for t in (f.tools or [f.tool])})
        primary.confidence = max(f.confidence for f in group)
        primary.fix = primary.fix or next((f.fix for f in group if f.fix), "")
        out.append(primary)
    return _fold_nearby_into_builtin(out)


def _fold_nearby_into_builtin(findings: list[Finding]) -> list[Finding]:
    """Taint analysers (Semgrep) report where untrusted input enters, built-in rules where it is used:
    an external finding with the same CWE within NEARBY_LINES of a built-in finding is the same defect.
    Built-in findings never fold into each other (three secrets on adjacent lines stay three), and
    dependency/secret findings never fold: each requirements line or credential is its own defect."""
    anchors = [f for f in findings if f.tool == "builtin"]
    out = []
    for f in findings:
        anchor = None
        if f.tool not in ("builtin", "llm") and f.cwe and f.category not in UNFOLDABLE:
            anchor = next((a for a in anchors if a.cwe == f.cwe and a.evidence.file_path == f.evidence.file_path
                           and abs(a.evidence.line_start - f.evidence.line_start) <= NEARBY_LINES), None)
        if anchor is None:
            out.append(f)
            continue
        anchor.tools = sorted(set(anchor.tools or [anchor.tool]) | set(f.tools or [f.tool]))
        anchor.confidence = max(anchor.confidence, f.confidence)
    return out


NEARBY_LINES = 2
UNFOLDABLE = {Category.DEPENDENCY, Category.SECRET}


def _enrich(f: Finding, llm, explain_budget: list[int]) -> None:
    index = runtime.knowledge_index()
    hits = index.search(f"{f.title} {f.description} {f.cwe or ''}", top_k=3, cwe_id=f.cwe)
    matching = [h for h in hits if f.cwe and h.chunk.cwe_id == f.cwe] or hits
    f.citations = [Citation(source=h.chunk.source, title=h.chunk.title, chunk_id=h.chunk.id, url=h.chunk.url)
                   for h in matching[:3]]
    if not f.owasp:
        f.owasp = next((h.chunk.owasp_id for h in matching if h.chunk.owasp_id and h.chunk.cwe_id == f.cwe), None)
    if not f.fix:
        f.fix = next((h.chunk.fix for h in matching if h.chunk.fix), "") or "Remediate following the cited guidance."

    past = runtime.semantic_memory().recall(f"{f.title} {f.evidence.snippet}", top_k=1, cwe_id=f.cwe)
    past_note = ""
    if past and past[0].chunk.cwe_id == f.cwe and past[0].chunk.fix:
        past_note = f" A similar issue was fixed before: {past[0].chunk.fix}"

    explanation = None
    if llm.enabled and explain_budget[0] > 0:
        explain_budget[0] -= 1
        guidance = "\n".join(f"[{h.chunk.id}] {h.chunk.content[:600]}" for h in matching[:3])
        data = llm.chat_json(EXPLAIN_PROMPT, f"Finding: {f.title} ({f.cwe})\nCode line: {mask_secrets(f.evidence.snippet)}\n"
                                             f"Guidance:\n{guidance}", max_tokens=300)
        explanation = (data or {}).get("explanation")
    if not explanation:
        body = matching[0].chunk.content.split("\n\nRecommended fix:")[0].strip() if matching else ""
        lead = re.split(r"(?<=[.!?])\s+", body)[0] if body else ""
        explanation = (f"{f.description.rstrip('.')}. {lead} Found at {f.evidence.file_path} line "
                       f"{f.evidence.line_start}.")
    f.explanation = mask_secrets(str(explanation)[:1200] + past_note)


def build_report(inp: dict[str, Any]) -> dict[str, Any]:
    settings = get_settings()
    catalog = cwe_catalog(settings.knowledge_dir)
    defects = [ReportDefect.model_validate(d) for d in inp.get("defects") or []]
    drop = {d.finding_id for d in defects if d.finding_id and d.code in UNRECOVERABLE}
    refresh = {d.finding_id for d in defects if d.finding_id and d.code not in UNRECOVERABLE}

    findings = [Finding.model_validate(f) for f in inp.get("findings", [])]
    findings = [f for f in findings if f.status == FindingStatus.CONFIRMED and f.id not in drop]
    findings = _merge(findings)

    llm = agent_llm()
    explain_budget = [15]
    findings.sort(key=lambda f: (-f.severity.rank, CATEGORY_ORDER.index(f.category.value), f.evidence.file_path,
                                 f.evidence.line_start))
    for f in findings:
        f.evidence.snippet = mask_secrets(f.evidence.snippet)
        f.description = mask_secrets(f.description)
        if f.cwe and f.tool == "llm" and f.cwe not in catalog:
            f.cwe = None  # never publish an unverifiable CWE produced by the model
        if not f.citations or not f.explanation or f.id in refresh:
            _enrich(f, llm, explain_budget)

    report = Report(
        scan_id=inp["scan_id"], repo=inp["repo"], branch=inp.get("branch", "main"),
        mode=ScanMode(inp.get("mode", "full")), commit=inp.get("commit"),
        summary=severity_counts(findings), findings=findings, files_scanned=int(inp.get("files_scanned", 0)),
        tools_run=sorted(set(inp.get("tools_run") or [])), rejected_count=int(inp.get("rejected_count", 0)),
        build_attempt=int(inp.get("attempt", 1)),
    )
    log.info("report built: %d findings (attempt %d)", len(findings), report.build_attempt)
    return {"report": dump(report)}


def render_report(inp: dict[str, Any]) -> dict[str, Any]:
    report = Report.model_validate(inp["report"])
    tools = runtime.tool_client()
    artifacts = {}
    for fmt, renderer in RENDERERS.items():
        content = renderer(report)
        saved = tools.call("report", "save_report", scan_id=report.scan_id, fmt=fmt,
                           content_b64=base64.b64encode(content).decode())
        artifacts[fmt] = saved["location"]
    return {"artifacts": artifacts}


HANDLERS = {"build_report": build_report, "render_report": render_report}


def create_app():
    from ..a2a.server import create_agent_app

    return create_agent_app(CARD, HANDLERS)
