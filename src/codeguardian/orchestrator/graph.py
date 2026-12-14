"""LangGraph agentic workflow: plan -> act -> observe -> reflect.

    prepare_repo -> scan -> validate_findings -> build_report -> validate_report
                                                    ^                 |
                                                    +-- defects (<=2) +
    validate_report -> publish -> (full) END
                               -> (pr)   decide_pr -> END | human_review (block)
    any error -> fail (fail-closed) -> (pr) human_review

Shared state: scan_id, mode, findings, report, retry_count, decision (+ bookkeeping fields).
Durable checkpoints (SQLite locally) let a run resume, and let `human_review` pause on a LangGraph
interrupt until a reviewer submits an override."""

from __future__ import annotations

import functools
import logging
import operator
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated, Any, Callable, TypedDict

from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from .. import runtime
from ..config import get_settings
from ..schema import Finding, Override, Report, ScanMode, ScanRequest, utcnow
from ..telemetry import record_event, span

log = logging.getLogger(__name__)


class ScanState(TypedDict, total=False):
    scan_id: str
    mode: str
    request: dict[str, Any]
    repo_path: str
    commit: str | None
    inventory: list[dict[str, Any]]
    target_files: list[str]
    changed_lines: dict[str, Any]
    check_run_id: int | None
    candidates: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    rejected_count: int
    tools_run: list[str]
    report: dict[str, Any] | None
    report_valid: bool
    defects: list[dict[str, Any]]
    retry_count: int
    decision: dict[str, Any] | None
    artifacts: dict[str, str]
    override: dict[str, Any] | None
    error: str | None
    status: str
    events: Annotated[list[dict[str, Any]], operator.add]


def _event(step: str, **data: Any) -> list[dict[str, Any]]:
    return [{"step": step, "at": utcnow(), **data}]


def node(name: str) -> Callable:
    """Wrap a node: tracing, timeline events, and conversion of exceptions into a fail-closed route."""

    def decorator(fn: Callable[[ScanState], dict[str, Any]]):
        @functools.wraps(fn)
        def wrapper(state: ScanState) -> dict[str, Any]:
            with span(f"node.{name}", scan_id=state.get("scan_id"), mode=state.get("mode")):
                try:
                    update = fn(state) or {}
                except GraphBubbleUp:  # interrupts must reach LangGraph
                    raise
                except Exception as exc:
                    log.exception("node %s failed", name)
                    return {"error": f"{name}: {type(exc).__name__}: {exc}"[:1000], "events": _event(name, ok=False)}
            update.setdefault("events", _event(name, ok=not update.get("error")))
            return update

        return wrapper

    return decorator


# --------------------------------------------------------------------------- nodes


def _affected_files(repo_path: str, changed: list[str], inventory: set[str]) -> set[str]:
    """Python files that import a changed module are re-scanned too (same agents)."""
    tools = runtime.tool_client()
    affected: set[str] = set()
    for path in changed:
        if not path.endswith(".py"):
            continue
        module = re.escape(path[:-3].split("/")[-1])
        if module == "__init__":
            continue
        pattern = rf"^\s*(from\s+[\w.]*\b{module}\b\s+import|import\s+[\w.]*\b{module}\b)"
        hits = tools.call("repo", "search_code", repo_path=repo_path, pattern=pattern, literal=False, max_results=50)
        affected.update(m["file_path"] for m in hits["matches"] if m["file_path"] in inventory)
    return affected - set(changed)


@node("prepare_repo")
def prepare_repo(state: ScanState) -> dict[str, Any]:
    settings = get_settings()
    req = ScanRequest.model_validate(state["request"])
    tools = runtime.tool_client()
    update: dict[str, Any] = {}
    try:
        changed_lines: dict[str, Any] = {}
        if req.mode == ScanMode.PR:
            check = tools.call("github", "create_check_run", repo_full_name=req.repo_full_name, head_sha=req.head_sha,
                               details_url=f"{settings.public_base_url}/scans/{state['scan_id']}")
            update["check_run_id"] = check.get("id")
            if state["request"].get("changed_lines") is not None:
                changed_lines = state["request"]["changed_lines"]
            else:
                pr_files = tools.call("github", "get_pr_files", repo_full_name=req.repo_full_name, pr_number=req.pr_number)
                changed_lines = {f["filename"]: f["changed_lines"] for f in pr_files["files"] if f["status"] != "removed"}

        clone = tools.call("repo", "clone_repo", repo_url=req.repo_url, branch=req.branch, scan_id=state["scan_id"])
        listing = tools.call("repo", "list_files", repo_path=clone["repo_path"])
        inventory = listing["files"]
        paths = {f["path"] for f in inventory}

        if req.mode == ScanMode.PR:
            changed_lines = {p: r for p, r in changed_lines.items() if p in paths}
            targets = sorted(set(changed_lines) | _affected_files(clone["repo_path"], list(changed_lines), paths))
        else:
            targets = sorted(paths)

        update.update({
            "repo_path": clone["repo_path"], "commit": clone.get("commit"), "inventory": inventory,
            "target_files": targets, "changed_lines": changed_lines, "retry_count": 0, "defects": [],
            "events": _event("prepare_repo", ok=True, files=len(inventory), targets=len(targets),
                             truncated=listing.get("truncated", False)),
        })
    except Exception as exc:  # keep check_run_id so the fail node can complete the check run
        log.exception("prepare_repo failed")
        update.update({"error": f"prepare_repo: {type(exc).__name__}: {exc}"[:1000], "events": _event("prepare_repo", ok=False)})
    return update


@node("scan")
def scan(state: ScanState) -> dict[str, Any]:
    settings = get_settings()
    targets = state.get("target_files", [])
    languages = {f["path"]: f["language"] for f in state.get("inventory", [])}
    groups = [targets[i : i + settings.files_per_group] for i in range(0, len(targets), settings.files_per_group)]
    skill = "scan_diff" if state["mode"] == ScanMode.PR.value else "scan_files"
    client = runtime.a2a_client()

    def run(group: list[str]) -> dict[str, Any]:
        payload = {"scan_id": state["scan_id"], "repo_path": state["repo_path"], "files": group,
                   "languages": {p: languages.get(p) for p in group}, "changed_lines": state.get("changed_lines", {})}
        return client.call("repo_scanner", skill, payload, scan_id=state["scan_id"])

    with ThreadPoolExecutor(max_workers=max(1, settings.max_parallel_groups)) as pool:
        results = list(pool.map(run, groups))  # any failed group raises -> fail-closed

    candidates = [f for r in results for f in r["findings"]]
    tools_run = sorted({t for r in results for t in r["tools_run"]})
    errors = [e for r in results for e in r.get("errors", [])]
    return {"candidates": candidates, "tools_run": tools_run,
            "events": _event("scan", ok=True, groups=len(groups), candidates=len(candidates), tool_errors=errors)}


@node("validate_findings")
def validate_findings(state: ScanState) -> dict[str, Any]:
    req = state["request"]
    out = runtime.a2a_client().call("code_validation", "validate_findings", {
        "scan_id": state["scan_id"], "repo": req.get("repo_full_name") or req["repo_url"],
        "repo_path": state["repo_path"], "findings": state.get("candidates", []),
    }, scan_id=state["scan_id"])
    confirmed = [f for f in out["findings"] if f["status"] == "confirmed"]
    return {"findings": confirmed, "rejected_count": out["rejected"],
            "events": _event("validate_findings", ok=True, confirmed=len(confirmed), rejected=out["rejected"])}


@node("build_report")
def build_report(state: ScanState) -> dict[str, Any]:
    req = state["request"]
    out = runtime.a2a_client().call("report_generator", "build_report", {
        "scan_id": state["scan_id"], "repo": req.get("repo_full_name") or req["repo_url"],
        "branch": req.get("branch", "main"), "mode": state["mode"], "commit": state.get("commit"),
        "findings": state.get("findings", []), "files_scanned": len(state.get("target_files", [])),
        "tools_run": state.get("tools_run", []), "rejected_count": state.get("rejected_count", 0),
        "defects": state.get("defects", []), "attempt": state.get("retry_count", 0) + 1,
    }, scan_id=state["scan_id"])
    return {"report": out["report"], "events": _event("build_report", ok=True, attempt=state.get("retry_count", 0) + 1)}


@node("validate_report")
def validate_report(state: ScanState) -> dict[str, Any]:
    out = runtime.a2a_client().call("report_validation", "validate_report", {
        "report": state["report"], "repo_path": state["repo_path"], "inventory": state.get("inventory", []),
    }, scan_id=state["scan_id"])
    valid = bool(out["valid"])
    # carry the confirmed findings forward minus nothing: the generator drops unrecoverable ones itself
    return {
        "report_valid": valid,
        "defects": out["defects"],
        "retry_count": state.get("retry_count", 0) + (0 if valid else 1),
        "findings": state["report"]["findings"] if not valid else state.get("findings", []),
        "events": _event("validate_report", ok=valid, defects=len(out["defects"])),
    }


@node("publish")
def publish(state: ScanState) -> dict[str, Any]:
    out = runtime.a2a_client().call("report_generator", "render_report", {"report": state["report"]},
                                    scan_id=state["scan_id"])
    report = Report.model_validate({**state["report"], "artifacts": out["artifacts"]})
    runtime.findings_history().save_scan(report)
    runtime.semantic_memory().remember(report.repo, [f for f in report.findings if not f.pre_existing])
    runtime.audit_log().record("report_published", report.scan_id, report.repo, findings=len(report.findings),
                               summary=report.summary, artifacts=out["artifacts"])
    record_event("scan_completed", scan_id=report.scan_id, findings=len(report.findings), **report.summary)
    status = "completed" if state["mode"] == ScanMode.FULL.value else state.get("status", "running")
    return {"report": report.model_dump(mode="json"), "artifacts": out["artifacts"], "status": status}


def _report_url(state: ScanState) -> str:
    return f"{get_settings().public_base_url}/scans/{state['scan_id']}/report?format=html"


def _publish_gate(state: ScanState, gate: dict[str, Any], report: dict[str, Any] | None) -> None:
    req = state["request"]
    runtime.a2a_client().call("pr_gate", "publish_result", {
        "repo_full_name": req["repo_full_name"], "pr_number": req["pr_number"], "head_sha": req["head_sha"],
        "check_run_id": state.get("check_run_id"), "gate": gate, "report": report, "report_url": _report_url(state),
    }, scan_id=state["scan_id"])


@node("decide_pr")
def decide_pr(state: ScanState) -> dict[str, Any]:
    gate = runtime.a2a_client().call("pr_gate", "decide_pr", {"report": state["report"], "report_valid": True},
                                     scan_id=state["scan_id"])
    _publish_gate(state, gate, state["report"])
    req = state["request"]
    runtime.audit_log().record("gate_decision", state["scan_id"], req["repo_full_name"], decision=gate["decision"],
                               reason=gate["reason"], pr=req["pr_number"])
    record_event("gate_decision", scan_id=state["scan_id"], decision=gate["decision"])
    blocked = gate["decision"] in ("block", "block_fail_closed")
    return {"decision": gate, "status": "awaiting_review" if blocked else gate["decision"]}


@node("fail")
def fail(state: ScanState) -> dict[str, Any]:
    reason = state.get("error") or (
        f"report failed validation after {get_settings().max_report_retries} rebuild(s): "
        + "; ".join(d["message"] for d in state.get("defects", []) if d.get("blocking"))[:500]
    )
    req = state["request"]
    repo = req.get("repo_full_name") or req["repo_url"]
    runtime.audit_log().record("scan_failed", state["scan_id"], repo, reason=reason)
    record_event("scan_failed", scan_id=state["scan_id"])
    if state["mode"] != ScanMode.PR.value:
        return {"status": "failed", "error": reason}
    gate = runtime.a2a_client().call("pr_gate", "decide_pr", {"report": None, "error": reason}, scan_id=state["scan_id"])
    try:
        _publish_gate(state, gate, None)
    except Exception:  # GitHub unreachable: the required status check stays pending, which still blocks
        log.exception("could not publish fail-closed result")
    return {"decision": gate, "status": "awaiting_review", "error": reason}


@node("human_review")
def human_review(state: ScanState) -> dict[str, Any]:
    payload = interrupt({
        "scan_id": state["scan_id"], "decision": state.get("decision"),
        "message": "Pull request blocked. Submit an override (reviewer + reason) to approve, or uphold the block.",
    })
    override = Override.model_validate(payload)
    req = state["request"]
    repo = req["repo_full_name"]
    store = runtime.document_store()
    store.upsert("overrides", {"id": f"ovr_{state['scan_id']}", "repo": repo, "scan_id": state["scan_id"],
                               "pr_number": req.get("pr_number"), "original_decision": (state.get("decision") or {}).get("decision"),
                               **override.model_dump(), "at": utcnow()})
    runtime.audit_log().record("reviewer_override", state["scan_id"], repo, actor=override.reviewer,
                               action=override.action, reason=override.reason)

    findings = {f["id"]: f for f in (state.get("report") or {}).get("findings", [])}
    memory = runtime.feedback_memory()
    for fid in override.false_positive_ids:
        if fid in findings:
            memory.add_false_positive(repo, Finding.model_validate(findings[fid]), override.reviewer, override.reason)

    if override.action != "approve":
        return {"override": override.model_dump(), "status": "blocked_upheld"}
    gate = runtime.a2a_client().call("pr_gate", "decide_pr", {"report": state.get("report"), "override": override.model_dump()},
                                     scan_id=state["scan_id"])
    _publish_gate(state, gate, state.get("report"))
    return {"override": override.model_dump(), "decision": gate, "status": "approved_by_override"}


# --------------------------------------------------------------------------- routing


def _ok(next_node: str) -> Callable[[ScanState], str]:
    return lambda s: "fail" if s.get("error") else next_node


def route_after_validation(state: ScanState) -> str:
    if state.get("error"):
        return "fail"
    if state.get("report_valid"):
        return "publish"
    if state.get("retry_count", 0) <= get_settings().max_report_retries:
        return "build_report"
    return "fail"


def route_after_publish(state: ScanState) -> str:
    if state.get("error"):
        return "fail"
    return "decide_pr" if state["mode"] == ScanMode.PR.value else END


def route_after_decision(state: ScanState) -> str:
    if state.get("error"):
        return "fail"
    return "human_review" if (state.get("decision") or {}).get("decision") in ("block", "block_fail_closed") else END


def build_graph(checkpointer=None):
    g = StateGraph(ScanState)
    for name, fn in [("prepare_repo", prepare_repo), ("scan", scan), ("validate_findings", validate_findings),
                     ("build_report", build_report), ("validate_report", validate_report), ("publish", publish),
                     ("decide_pr", decide_pr), ("fail", fail), ("human_review", human_review)]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", _ok("scan"), ["scan", "fail"])
    g.add_conditional_edges("scan", _ok("validate_findings"), ["validate_findings", "fail"])
    g.add_conditional_edges("validate_findings", _ok("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", _ok("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges("validate_report", route_after_validation, ["build_report", "publish", "fail"])
    g.add_conditional_edges("publish", route_after_publish, ["decide_pr", "fail", END])
    g.add_conditional_edges("decide_pr", route_after_decision, ["human_review", "fail", END])
    g.add_conditional_edges("fail", lambda s: "human_review" if s["mode"] == ScanMode.PR.value else END,
                            ["human_review", END])
    g.add_edge("human_review", END)
    return g.compile(checkpointer=checkpointer)
