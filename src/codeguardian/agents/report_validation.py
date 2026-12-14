"""Report Validation Agent - validate_report: no hallucinated references reach a published report.

Deterministic checks are authoritative (paths, line ranges, verbatim evidence, CWE / OWASP ids,
citations, summary consistency, secret masking). When Azure OpenAI / Foundry is configured an LLM
reviewer additionally flags explanations that claim things the evidence does not support (as
non-blocking warnings, so a flaky model can never block a merge on its own)."""

from __future__ import annotations

import logging
from typing import Any

from ..a2a.protocol import AgentCard, AgentSkill
from ..config import get_settings
from ..rag.chunker import cwe_catalog, owasp_ids
from ..schema import CWE_RE, FindingStatus, Report, ReportDefect, ValidationResult, dump, severity_counts
from ..security import contains_unmasked_secret
from .common import SourceCache, agent_llm, locate_snippet

log = logging.getLogger(__name__)

CARD = AgentCard(
    name="report-validation-agent",
    description="Validates report completeness and evidence: paths, lines, snippets, CWE/OWASP ids, citations.",
    skills=[AgentSkill(id="validate_report", name="Validate report",
                       description="Return defects; the orchestrator rebuilds the report (max 2) or fails closed.",
                       input_keys=["report", "repo_path", "inventory"])],
    capabilities={"streaming": False, "stateless": True, "hosting": "Azure AI Foundry Agent Service (optional)"},
)

GROUNDING_PROMPT = (
    "You audit a security report. For each item, decide if the explanation makes claims not supported by the "
    'code line and CWE. Respond with JSON: {"unsupported": [<item ids>]}.'
)


def validate_report(inp: dict[str, Any]) -> dict[str, Any]:
    settings = get_settings()
    report = Report.model_validate(inp["report"])
    inventory: dict[str, int] = {f["path"]: f["lines"] for f in inp.get("inventory", [])}
    source = SourceCache(inp["repo_path"])
    catalog = cwe_catalog(settings.knowledge_dir)
    valid_owasp = owasp_ids(settings.knowledge_dir)
    defects: list[ReportDefect] = []
    seen: set[str] = set()

    def defect(code: str, message: str, finding_id: str | None = None, blocking: bool = True) -> None:
        defects.append(ReportDefect(code=code, message=message, finding_id=finding_id, blocking=blocking))

    for f in report.findings:
        path, line = f.evidence.file_path, f.evidence.line_start
        if f.status != FindingStatus.CONFIRMED:
            defect("not_confirmed", "report contains an unconfirmed finding", f.id)
        if path not in inventory:
            defect("unknown_path", f"file {path!r} is not in the scanned inventory", f.id)
            continue
        if not 1 <= line <= inventory[path]:
            defect("line_out_of_range", f"line {line} outside 1..{inventory[path]} in {path}", f.id)
            continue
        lines = source.lines(path)
        if lines is None or locate_snippet(lines, line, f.evidence.snippet, window=0) is None:
            defect("evidence_mismatch", f"snippet not found at {path}:{line}", f.id)
        if f.cwe:
            if not CWE_RE.match(f.cwe):
                defect("invalid_cwe_format", f"malformed CWE id {f.cwe!r}", f.id)
            elif f.cwe not in catalog:
                # model-produced ids must be verifiable; tool ids are trusted but flagged
                defect("unknown_cwe", f"{f.cwe} not in CWE catalog", f.id, blocking=f.tool == "llm")
            if not f.citations:
                defect("missing_citation", "finding has no knowledge-base citation", f.id)
        if f.owasp and f.owasp not in valid_owasp:
            defect("invalid_owasp", f"unknown OWASP id {f.owasp!r}", f.id)
        if not f.fix.strip():
            defect("missing_fix", "finding has no remediation", f.id)
        if not f.explanation.strip():
            defect("missing_explanation", "finding has no explanation", f.id)
        for text in (f.evidence.snippet, f.explanation, f.description):
            if contains_unmasked_secret(text):
                defect("unmasked_secret", "secret value present in report text", f.id)
                break
        if f.dedupe_key in seen:
            defect("duplicate", f"duplicate finding at {f.dedupe_key}", f.id)
        seen.add(f.dedupe_key)

    expected = severity_counts(report.findings)
    if {k: report.summary.get(k, 0) for k in expected} != expected:
        defect("summary_mismatch", f"summary {report.summary} != computed {expected}")

    llm = agent_llm()
    if llm.enabled and report.findings:
        items = "\n".join(f"{f.id}: {f.cwe} | code: {f.evidence.snippet[:200]} | explanation: {f.explanation[:400]}"
                          for f in report.findings[:25])
        data = llm.chat_json(GROUNDING_PROMPT, items, max_tokens=400) or {}
        ids = {f.id for f in report.findings}
        for fid in data.get("unsupported", []) if isinstance(data.get("unsupported"), list) else []:
            if fid in ids:
                defect("unsupported_claim", "explanation may overstate the evidence", fid, blocking=False)

    result = ValidationResult(valid=not any(d.blocking for d in defects), defects=defects)
    log.info("report validation: valid=%s defects=%d", result.valid, len(defects))
    return dump(result)


HANDLERS = {"validate_report": validate_report}


def create_app():
    from ..a2a.server import create_agent_app

    return create_agent_app(CARD, HANDLERS)
