"""PR Gate Agent - decide_pr (deterministic policy) and publish_result (check run + PR review)."""

from __future__ import annotations

import logging
from typing import Any

from .. import runtime
from ..a2a.protocol import AgentCard, AgentSkill
from ..policy import decide
from ..schema import FindingStatus, GateDecision, GateResult, Override, Report, dump

log = logging.getLogger(__name__)

CARD = AgentCard(
    name="pr-gate-agent",
    description="Applies the deterministic PR gate policy and publishes the result to GitHub.",
    skills=[
        AgentSkill(id="decide_pr", name="Decide PR", description="Policy decision: block / approve / fail-closed / override.",
                   input_keys=["report", "error", "report_valid", "override"]),
        AgentSkill(id="publish_result", name="Publish result", description="Complete the check run and post a review.",
                   input_keys=["repo_full_name", "pr_number", "head_sha", "check_run_id", "gate", "report", "report_url"]),
    ],
)

TITLES = {
    GateDecision.BLOCK: "Blocked: security issues must be fixed",
    GateDecision.BLOCK_FAIL_CLOSED: "Blocked (fail-closed): scan did not complete",
    GateDecision.APPROVE_WITH_WARNINGS: "Approved with warnings",
    GateDecision.APPROVE: "Approved: no findings",
    GateDecision.APPROVE_OVERRIDE: "Approved by reviewer override",
}


def decide_pr(inp: dict[str, Any]) -> dict[str, Any]:
    report = Report.model_validate(inp["report"]) if inp.get("report") else None
    override = Override.model_validate(inp["override"]) if inp.get("override") else None
    gate = decide(report, scan_error=inp.get("error"), report_valid=inp.get("report_valid", True), override=override)
    return dump(gate)


def _summary(gate: GateResult, report: Report | None, report_url: str | None) -> str:
    parts = [f"**{TITLES[gate.decision]}**", "", gate.reason, ""]
    if gate.counts:
        parts.append(" | ".join(f"{k}: {v}" for k, v in gate.counts.items()))
        parts.append("")
    if report:
        active = [f for f in report.findings if f.status == FindingStatus.CONFIRMED and not f.pre_existing]
        for f in active[:15]:
            parts.append(f"- **{f.severity.value.upper()}** `{f.evidence.file_path}:{f.evidence.line_start}` "
                         f"{f.title} ({f.cwe or 'n/a'})")
        if len(active) > 15:
            parts.append(f"- ... and {len(active) - 15} more")
        pre = sum(1 for f in report.findings if f.pre_existing)
        if pre:
            parts.append(f"\n{pre} pre-existing finding(s) outside this diff are listed in the full report.")
    if report_url:
        parts.append(f"\nFull report: {report_url}")
    if gate.decision.blocks:
        parts.append("\nA reviewer can override with a recorded reason via the CodeGuardian override API.")
    return "\n".join(parts)


def publish_result(inp: dict[str, Any]) -> dict[str, Any]:
    gate = GateResult.model_validate(inp["gate"])
    report = Report.model_validate(inp["report"]) if inp.get("report") else None
    repo, pr, sha = inp["repo_full_name"], inp["pr_number"], inp["head_sha"]
    tools = runtime.tool_client()
    summary = _summary(gate, report, inp.get("report_url"))

    check = tools.call("github", "complete_check_run", repo_full_name=repo, check_run_id=inp.get("check_run_id"),
                       head_sha=sha, conclusion=gate.check_conclusion, title=TITLES[gate.decision], summary=summary,
                       details_url=inp.get("report_url"))
    comments = []
    if report and gate.decision == GateDecision.BLOCK:
        for f in report.findings:
            if f.status == FindingStatus.CONFIRMED and not f.pre_existing and f.severity.rank >= 3:
                comments.append({"path": f.evidence.file_path, "line": f.evidence.line_start,
                                 "body": f"**{f.severity.value.upper()} - {f.title}** ({f.cwe or 'n/a'})\n\n"
                                         f"{f.explanation}\n\n**Fix:** {f.fix}"})
    review = tools.call("github", "post_review", repo_full_name=repo, pr_number=pr, event=gate.review_event,
                        body=summary, comments=comments or None, commit_id=sha)
    log.info("published gate %s for %s#%s", gate.decision.value, repo, pr)
    return {"check_run": check, "review": review}


HANDLERS = {"decide_pr": decide_pr, "publish_result": publish_result}


def create_app():
    from ..a2a.server import create_agent_app

    return create_agent_app(CARD, HANDLERS)
