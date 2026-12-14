from codeguardian.policy import decide
from codeguardian.schema import (
    Category,
    Evidence,
    Finding,
    FindingStatus,
    GateDecision,
    Override,
    Report,
    ScanMode,
    Severity,
)


def finding(severity, category=Category.VULNERABILITY, pre_existing=False):
    return Finding(rule_id="r", title="t", category=category, severity=severity, status=FindingStatus.CONFIRMED,
                   evidence=Evidence(file_path="a.py", line_start=1, snippet="x"), pre_existing=pre_existing)


def report(*findings):
    return Report(scan_id="s", repo="o/r", branch="main", mode=ScanMode.PR, findings=list(findings))


def test_critical_or_major_vulnerability_blocks():
    assert decide(report(finding(Severity.CRITICAL))).decision == GateDecision.BLOCK
    result = decide(report(finding(Severity.MAJOR, Category.BUG)))
    assert result.decision == GateDecision.BLOCK
    assert result.check_conclusion == "failure" and result.review_event == "REQUEST_CHANGES"


def test_minor_findings_and_code_smells_approve_with_warnings():
    result = decide(report(finding(Severity.MINOR), finding(Severity.MAJOR, Category.CODE_SMELL)))
    assert result.decision == GateDecision.APPROVE_WITH_WARNINGS
    assert result.check_conclusion == "success"


def test_no_findings_approves():
    assert decide(report()).decision == GateDecision.APPROVE


def test_pre_existing_findings_do_not_block():
    assert decide(report(finding(Severity.CRITICAL, pre_existing=True))).decision == GateDecision.APPROVE


def test_fail_closed_on_error_missing_or_invalid_report():
    assert decide(report(), scan_error="timeout").decision == GateDecision.BLOCK_FAIL_CLOSED
    assert decide(None).decision == GateDecision.BLOCK_FAIL_CLOSED
    assert decide(report(), report_valid=False).decision == GateDecision.BLOCK_FAIL_CLOSED


def test_reviewer_override_approves_and_is_attributed():
    ovr = Override(reviewer="alice", reason="accepted risk, ticket SEC-12")
    result = decide(report(finding(Severity.CRITICAL)), override=ovr)
    assert result.decision == GateDecision.APPROVE_OVERRIDE
    assert "alice" in result.reason


def test_uphold_override_keeps_block():
    ovr = Override(reviewer="bob", reason="must fix", action="uphold")
    assert decide(report(finding(Severity.CRITICAL)), override=ovr).decision == GateDecision.BLOCK
