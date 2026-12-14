"""PR Gate Decision Policy - code decides, not the LLM.

| Condition                                       | Decision                        |
|-------------------------------------------------|---------------------------------|
| Any critical / major vulnerability, bug or error| BLOCK - request changes         |
| Only minor findings or code smells              | APPROVE with warnings           |
| No findings                                     | APPROVE - check success         |
| Scan failed, timed out or report invalid        | BLOCK (fail closed)             |
| Reviewer override with reason                   | APPROVE (recorded in Cosmos)    |
"""

from __future__ import annotations

from .schema import (
    Category,
    FindingStatus,
    GateDecision,
    GateResult,
    Override,
    Report,
    Severity,
    severity_counts,
)

BLOCKING_SEVERITIES = {Severity.CRITICAL, Severity.MAJOR}
BLOCKING_CATEGORIES = {Category.VULNERABILITY, Category.SECRET, Category.DEPENDENCY, Category.BUG, Category.ERROR}


def decide(
    report: Report | None,
    *,
    scan_error: str | None = None,
    report_valid: bool = True,
    override: Override | None = None,
) -> GateResult:
    if override is not None and override.action == "approve":
        return GateResult(
            decision=GateDecision.APPROVE_OVERRIDE,
            reason=f"Approved by reviewer {override.reviewer}: {override.reason}",
            counts=severity_counts(report.findings) if report else {},
            check_conclusion="success",
            review_event="APPROVE",
        )

    if scan_error or report is None or not report_valid:
        why = scan_error or ("report failed validation" if report is not None else "no report produced")
        return GateResult(
            decision=GateDecision.BLOCK_FAIL_CLOSED,
            reason=f"Fail-closed: {why}",
            check_conclusion="failure",
            review_event="REQUEST_CHANGES",
        )

    active = [f for f in report.findings if f.status == FindingStatus.CONFIRMED and not f.pre_existing]
    counts = severity_counts(active)
    blocking = [f for f in active if f.severity in BLOCKING_SEVERITIES and f.category in BLOCKING_CATEGORIES]

    if blocking:
        return GateResult(
            decision=GateDecision.BLOCK,
            reason=f"{len(blocking)} critical/major issue(s) must be fixed before merge",
            counts=counts,
            check_conclusion="failure",
            review_event="REQUEST_CHANGES",
        )
    if active:
        return GateResult(
            decision=GateDecision.APPROVE_WITH_WARNINGS,
            reason=f"Approved with {len(active)} minor finding(s) / code smell(s)",
            counts=counts,
            check_conclusion="success",
            review_event="APPROVE",
        )
    return GateResult(
        decision=GateDecision.APPROVE,
        reason="No findings",
        counts=counts,
        check_conclusion="success",
        review_event="APPROVE",
    )
