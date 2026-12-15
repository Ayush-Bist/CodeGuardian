"""Code Validation Agent - validate_findings: confirm evidence, set severity, drop known false positives.

Order of checks (cheapest and most deterministic first):
1. evidence: file exists, line in range, snippet really is on that line
2. inline suppression (# nosec / # codeguardian: ignore)
3. feedback memory: fingerprints reviewers previously accepted as false positives
4. known false-positive heuristics (test fixtures, non-security hashing ...)
5. severity normalisation by CWE baseline; test code downgraded
6. low-confidence / LLM-sourced findings get an LLM second opinion when available
"""

from __future__ import annotations

import logging
import re
from typing import Any

from .. import runtime
from ..a2a.protocol import AgentCard, AgentSkill
from ..schema import Category, Finding, FindingStatus, Severity, dump
from ..security import UNTRUSTED_DATA_POLICY, mask_secrets, wrap_untrusted
from .common import SourceCache, agent_llm, locate_snippet

log = logging.getLogger(__name__)

CARD = AgentCard(
    name="code-validation-agent",
    description="Confirms or rejects candidate findings, sets severity and filters known false positives.",
    skills=[AgentSkill(id="validate_findings", name="Validate findings",
                       description="Confirm evidence, normalise severity, apply feedback memory.",
                       input_keys=["scan_id", "repo", "repo_path", "findings"])],
)

CWE_BASELINE: dict[str, Severity] = {
    "CWE-89": Severity.CRITICAL, "CWE-78": Severity.CRITICAL, "CWE-94": Severity.CRITICAL,
    "CWE-95": Severity.CRITICAL, "CWE-798": Severity.CRITICAL, "CWE-259": Severity.CRITICAL,
    "CWE-321": Severity.CRITICAL, "CWE-347": Severity.CRITICAL,
    "CWE-502": Severity.MAJOR, "CWE-22": Severity.MAJOR, "CWE-918": Severity.MAJOR, "CWE-79": Severity.MAJOR,
    "CWE-327": Severity.MAJOR, "CWE-328": Severity.MAJOR, "CWE-330": Severity.MAJOR, "CWE-338": Severity.MAJOR,
    "CWE-295": Severity.MAJOR, "CWE-489": Severity.MAJOR, "CWE-1427": Severity.MAJOR, "CWE-611": Severity.MAJOR,
    "CWE-377": Severity.MINOR, "CWE-396": Severity.MINOR, "CWE-390": Severity.MINOR, "CWE-703": Severity.MINOR,
}
SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321"}
TEST_PATH = re.compile(r"(^|/)(tests?|testing|__tests__|fixtures?)/|(^|/)test_[^/]*\.py$|_test\.(py|go|js|ts)$")
DOWNGRADE = {Severity.CRITICAL: Severity.MINOR, Severity.MAJOR: Severity.MINOR, Severity.MINOR: Severity.INFO,
             Severity.INFO: Severity.INFO}
SUPPRESS = re.compile(r"#\s*nosec\b|codeguardian:\s*ignore")

CONFIRM_PROMPT = (
    "You are the Code Validation Agent of CodeGuardian AI. Decide whether a reported issue is a true positive "
    "in the given code context. " + UNTRUSTED_DATA_POLICY +
    ' Respond with JSON: {"true_positive": bool, "reason": str}.'
)


# Advisory rules that flag an import or a generic API, not a vulnerable call. The dangerous call site
# (shell=True, pickle.loads, ...) is reported by its own rule, so these add noise without new signal.
INFORMATIONAL_RULES = {"bandit:B403", "bandit:B404", "bandit:B603", "bandit:B607"}


def _known_false_positive(f: Finding, line: str, is_test: bool) -> str | None:
    if f.rule_id in INFORMATIONAL_RULES:
        return "informational import/API advisory; the vulnerable call site is reported by its own rule"
    if is_test and f.category == Category.SECRET:
        return "credential-like literal in test fixture"
    if f.cwe in ("CWE-327", "CWE-328") and "usedforsecurity=False" in line.replace(" ", ""):
        return "hash explicitly marked usedforsecurity=False"
    if f.rule_id.startswith("bandit:B101") and is_test:
        return "assert in test code"
    return None


def _llm_confirm(llm, f: Finding, lines: list[str]) -> tuple[bool, str] | None:
    start = max(1, f.evidence.line_start - 10)
    context = "\n".join(lines[start - 1 : f.evidence.line_start + 10])
    user = (
        f"Reported issue: {f.title} ({f.cwe or 'no CWE'}) at line {f.evidence.line_start - start + 1} of the excerpt.\n"
        f"Description: {f.description}\n\n{wrap_untrusted(f.evidence.file_path, mask_secrets(context))}"
    )
    data = llm.chat_json(CONFIRM_PROMPT, user, max_tokens=300)
    if not data or "true_positive" not in data:
        return None
    return bool(data["true_positive"]), str(data.get("reason", ""))[:300]


def validate_findings(inp: dict[str, Any]) -> dict[str, Any]:
    repo, repo_path = inp["repo"], inp["repo_path"]
    source = SourceCache(repo_path)
    accepted_fps = runtime.feedback_memory().false_positive_fingerprints(repo)
    llm = agent_llm()
    results: list[Finding] = []

    for raw in inp.get("findings", []):
        f = Finding.model_validate(raw)
        lines = source.lines(f.evidence.file_path)
        reason: str | None = None

        if lines is None:
            reason = "file not found in repository"
        elif not 1 <= f.evidence.line_start <= len(lines):
            reason = "line number out of range"
        else:
            located = locate_snippet(lines, f.evidence.line_start, f.evidence.snippet)
            if located is None:
                reason = "evidence snippet does not match source"
            else:
                f.evidence.line_start = f.evidence.line_end = located
                actual = lines[located - 1]
                f.evidence.snippet = actual.strip()[:400]
                is_test = bool(TEST_PATH.search(f.evidence.file_path))
                if SUPPRESS.search(actual):
                    reason = "suppressed inline (# nosec / codeguardian: ignore)"
                elif f.fingerprint in accepted_fps:
                    reason = "previously accepted as false positive (feedback memory)"
                else:
                    reason = _known_false_positive(f, actual, is_test)
                if reason is None:
                    if f.cwe in SECRET_CWES:
                        f.category = Category.SECRET
                    if f.cwe in CWE_BASELINE and f.category != Category.DEPENDENCY:
                        f.severity = CWE_BASELINE[f.cwe]
                    if is_test:
                        f.severity = DOWNGRADE[f.severity]
                        f.validation_note = "test code - severity downgraded"
                    if f.tool == "llm" or f.confidence < 0.5:
                        verdict = _llm_confirm(llm, f, lines) if llm.enabled else None
                        if verdict is not None and not verdict[0]:
                            reason = f"LLM second opinion: {verdict[1] or 'not a true positive'}"
                        elif verdict is None and f.confidence < 0.5:
                            reason = "low confidence and no second opinion available"
                        elif verdict is not None:
                            f.confidence = min(1.0, f.confidence + 0.15)

        if reason:
            f.status, f.validation_note = FindingStatus.REJECTED, reason
        else:
            f.status = FindingStatus.CONFIRMED
            f.validation_note = f.validation_note or "evidence verified"
        results.append(f)

    confirmed = [f for f in results if f.status == FindingStatus.CONFIRMED]
    log.info("validation: %d confirmed, %d rejected", len(confirmed), len(results) - len(confirmed))
    return {"findings": dump(results), "confirmed": len(confirmed), "rejected": len(results) - len(confirmed),
            "llm": llm.budget.snapshot()}


HANDLERS = {"validate_findings": validate_findings}


def create_app():
    from ..a2a.server import create_agent_app

    return create_agent_app(CARD, HANDLERS)
