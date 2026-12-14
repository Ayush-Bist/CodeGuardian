"""End-to-end LangGraph workflow tests (offline, in-process agents and tools)."""

from pathlib import Path

from codeguardian import runtime
from codeguardian.orchestrator.service import ScanService
from codeguardian.schema import Override, ScanMode, ScanRequest


def pr_request(repo: Path, changed) -> dict:
    data = ScanRequest(repo_url=str(repo), mode=ScanMode.PR, repo_full_name="acme/shop", pr_number=7,
                       head_sha="a" * 40).model_dump(mode="json")
    data["changed_lines"] = changed
    return data


def test_full_scan_produces_validated_report_and_artifacts(seeded_copy):
    service = ScanService()
    request = ScanRequest(repo_url=str(seeded_copy), mode=ScanMode.FULL)
    scan_id = service.submit(request)
    doc = service.run(scan_id, request)
    assert doc["status"] == "completed", doc
    state = service.state(scan_id)
    assert state["report_valid"] and state["retry_count"] == 0
    assert {"html", "json", "pdf"} <= set(doc["artifacts"])
    pdf = runtime.report_store().load(scan_id, "pdf")
    assert pdf.startswith(b"%PDF")
    html = runtime.report_store().load(scan_id, "html").decode()
    assert "AKIAQ3EGTZK7PLMN4RWX" not in html and "Sup3rS3cretPa55!" not in html  # secrets masked
    steps = [e["step"] for e in doc["timeline"]]
    assert steps == ["prepare_repo", "scan", "validate_findings", "build_report", "validate_report", "publish"]
    assert runtime.findings_history().for_repo(str(seeded_copy))
    # workspace is cleaned up after the run
    assert not (runtime.get_settings().workspace_dir / scan_id).exists()


def test_pr_gate_blocks_then_reviewer_override_approves(seeded_copy):
    service = ScanService()
    data = pr_request(seeded_copy, {"auth.py": None})
    scan_id = service.submit(ScanRequest.model_validate(data))
    doc = service.run(scan_id, data)
    assert doc["status"] == "awaiting_review"
    assert doc["decision"]["decision"] == "block"
    state = service.state(scan_id)
    jwt_finding = next(f for f in state["report"]["findings"] if f["cwe"] == "CWE-347")

    result = service.override(scan_id, Override(reviewer="alice", reason="test-only token parser, SEC-42",
                                                false_positive_ids=[jwt_finding["id"]]))
    assert result["status"] == "approved_by_override"
    assert result["decision"]["decision"] == "approve_override"
    events = [a["event"] for a in runtime.audit_log().for_scan(scan_id)]
    assert "reviewer_override" in events and "gate_decision" in events
    assert runtime.document_store().get("overrides", f"ovr_{scan_id}")["reviewer"] == "alice"

    # Feedback memory: the same finding is now rejected on the next PR scan -> approve.
    scan2 = service.submit(ScanRequest.model_validate(data))
    assert service.run(scan2, data)["status"] == "approve"


def test_pr_findings_outside_diff_are_pre_existing(seeded_copy):
    service = ScanService()
    data = pr_request(seeded_copy, {"storage.py": [[36, 40]]})  # only the bare-except hunk changed
    scan_id = service.submit(ScanRequest.model_validate(data))
    doc = service.run(scan_id, data)
    report = service.state(scan_id)["report"]
    active = [f for f in report["findings"] if not f["pre_existing"]]
    assert [f["cwe"] for f in active] == ["CWE-396"]
    assert doc["decision"]["decision"] == "approve_with_warnings"
    # app.py imports storage -> scanned as an affected file, its findings are pre-existing
    assert any(f["evidence"]["file_path"] == "app.py" and f["pre_existing"] for f in report["findings"])


def test_clean_pr_is_approved(seeded_copy):
    service = ScanService()
    data = pr_request(seeded_copy, {"safe_utils.py": None})
    scan_id = service.submit(ScanRequest.model_validate(data))
    assert service.run(scan_id, data)["decision"]["decision"] == "approve"


def test_scanner_failure_fails_closed(seeded_copy, monkeypatch):
    from codeguardian.agents import repo_scanner

    def boom(_inp):
        raise TimeoutError("analyser timed out")

    monkeypatch.setitem(repo_scanner.HANDLERS, "scan_diff", boom)
    service = ScanService()
    data = pr_request(seeded_copy, {"auth.py": None})
    scan_id = service.submit(ScanRequest.model_validate(data))
    doc = service.run(scan_id, data)
    assert doc["decision"]["decision"] == "block_fail_closed"
    assert doc["status"] == "awaiting_review"
    assert "timed out" in doc["error"]


def test_invalid_report_rebuilds_at_most_twice_then_fails_closed(seeded_copy, monkeypatch):
    from codeguardian.agents import report_validation

    calls = []

    def always_invalid(inp):
        calls.append(1)
        return {"valid": False, "defects": [{"code": "summary_mismatch", "message": "forced", "blocking": True}]}

    monkeypatch.setitem(report_validation.HANDLERS, "validate_report", always_invalid)
    service = ScanService()
    data = pr_request(seeded_copy, {"auth.py": None})
    scan_id = service.submit(ScanRequest.model_validate(data))
    doc = service.run(scan_id, data)
    assert len(calls) == 3  # initial build + 2 rebuilds
    assert doc["decision"]["decision"] == "block_fail_closed"


def test_bad_repository_fails_full_scan():
    service = ScanService()
    request = ScanRequest(repo_url="/definitely/not/here", mode=ScanMode.FULL)
    scan_id = service.submit(request)
    doc = service.run(scan_id, request)
    assert doc["status"] == "failed" and "prepare_repo" in doc["error"]
