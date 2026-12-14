"""codeguardian CLI.

  codeguardian scan <path-or-url> [--branch main] [--out reports/]   full scan, in-process
  codeguardian pr <path> --repo owner/name --pr 1 --sha <sha> [--changed file.py:10-20 ...]
  codeguardian serve <service> [--port N]                             run one service
  codeguardian ingest                                                 build the RAG index
  codeguardian evaluate                                               precision/recall on seeded repo
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

SERVICES = {
    "orchestrator": ("app", None, 8000),
    "repo-scanner": ("agent", "repo_scanner", 8001),
    "code-validation": ("agent", "code_validation", 8002),
    "report-generator": ("agent", "report_generator", 8003),
    "report-validation": ("agent", "report_validation", 8004),
    "pr-gate": ("agent", "pr_gate", 8005),
    "repo-mcp": ("mcp", "repo", 8101),
    "analysis-mcp": ("mcp", "analysis", 8102),
    "github-mcp": ("mcp", "github", 8103),
    "report-mcp": ("mcp", "report", 8104),
}


def _print_summary(service, scan_id: str) -> dict:
    doc = service.status(scan_id) or {}
    state = service.state(scan_id)
    report = state.get("report") or {}
    print(f"\nscan {scan_id}: {doc.get('status')}")
    if doc.get("error"):
        print(f"  error: {doc['error']}")
    if report:
        print(f"  findings: {len(report['findings'])}  summary: {report['summary']}  tools: {', '.join(report['tools_run'])}")
        for f in report["findings"][:50]:
            ev = f["evidence"]
            flag = " (pre-existing)" if f.get("pre_existing") else ""
            print(f"  [{f['severity']:<8}] {ev['file_path']}:{ev['line_start']:<5} {f['cwe'] or '-':<9} {f['title']}{flag}")
    if state.get("decision"):
        print(f"  gate: {state['decision']['decision']} - {state['decision']['reason']}")
    return doc


def _export(scan_id: str, out: Path) -> None:
    from . import runtime

    out.mkdir(parents=True, exist_ok=True)
    for fmt in ("html", "json", "pdf"):
        try:
            data = runtime.tool_client().call("report", "get_report", scan_id=scan_id, fmt=fmt)
        except FileNotFoundError:
            continue
        target = out / f"{scan_id}.{fmt}"
        target.write_bytes(base64.b64decode(data["content_b64"]))
        print(f"  wrote {target}")


def _parse_changed(items: list[str]) -> dict:
    changed: dict = {}
    for item in items:
        path, _, span = item.partition(":")
        if not span:
            changed[path] = None
            continue
        start, _, end = span.partition("-")
        changed.setdefault(path, []).append([int(start), int(end or start)])
    return changed


def load_dotenv(path: Path | None = None) -> None:
    """Load KEY=VALUE lines from .env (cwd, then project root). Real env vars always win."""
    import os

    from .config import PROJECT_ROOT

    candidates = [path] if path else [Path.cwd() / ".env", PROJECT_ROOT / ".env"]
    for candidate in candidates:
        if candidate and candidate.is_file():
            for raw in candidate.read_text(encoding="utf-8-sig").splitlines():
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key, value = key.strip().removeprefix("export ").strip(), value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                    value = value[1:-1]
                if key and value and key not in os.environ:
                    os.environ[key] = value
            return


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(prog="codeguardian", description="CodeGuardian AI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="full repository scan (in-process)")
    p_scan.add_argument("repo")
    p_scan.add_argument("--branch", default="main")
    p_scan.add_argument("--out", type=Path, default=Path("reports"))

    p_pr = sub.add_parser("pr", help="PR gate scan (in-process; GitHub writes are dry-run without a token)")
    p_pr.add_argument("repo")
    p_pr.add_argument("--repo-name", required=True, help="owner/name")
    p_pr.add_argument("--pr", type=int, required=True)
    p_pr.add_argument("--sha", default="0" * 40)
    p_pr.add_argument("--branch", default="main")
    p_pr.add_argument("--changed", nargs="*", default=None, help="file.py or file.py:START-END (skips GitHub lookup)")

    p_serve = sub.add_parser("serve", help="run a service")
    p_serve.add_argument("service", choices=sorted(SERVICES))
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int)

    sub.add_parser("ingest", help="build the RAG knowledge index")
    p_eval = sub.add_parser("evaluate", help="precision / recall on the seeded repository")
    p_eval.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    from .security import configure_logging

    configure_logging()

    if args.cmd == "serve":
        import uvicorn

        kind, target, default_port = SERVICES[args.service]
        port = args.port or default_port
        if kind == "mcp":
            from .mcp_servers import serve

            serve(target, host=args.host, port=port)
        elif kind == "agent":
            import importlib

            module = importlib.import_module(f"codeguardian.agents.{target}")
            uvicorn.run(module.create_app(), host=args.host, port=port)
        else:
            from .orchestrator.app import create_app

            uvicorn.run(create_app(), host=args.host, port=port)
        return 0

    if args.cmd == "ingest":
        from .rag.ingest import ingest

        print(json.dumps(ingest(), indent=2))
        return 0

    if args.cmd == "evaluate":
        from .evaluation import evaluate

        result = evaluate()
        data = result.to_dict()
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            print(f"recall {result.recall:.0%} (target >= 80%) | precision {result.precision:.0%} | "
                  f"false positives {result.false_positive_rate:.0%} (target <= 20%) | "
                  f"{result.true_positives}/{result.total_defects} defects found, {result.total_findings} findings")
            for m in result.missed:
                print(f"  missed: {m['file']}:{m['line']} {m['cwe']} {m['description']}")
            for fp in result.false_positives:
                print(f"  false positive: {fp['file']}:{fp['line']} {fp['cwe']} {fp['title']}")
            print("PASS" if result.passed else "FAIL")
        return 0 if result.passed else 1

    from .orchestrator.service import ScanService
    from .schema import ScanMode, ScanRequest

    service = ScanService()
    if args.cmd == "scan":
        request = ScanRequest(repo_url=args.repo, branch=args.branch, mode=ScanMode.FULL, requested_by="cli")
        scan_id = service.submit(request)
        service.run(scan_id, request)
        doc = _print_summary(service, scan_id)
        _export(scan_id, args.out)
        return 0 if doc.get("status") == "completed" else 2

    request_data = ScanRequest(repo_url=args.repo, branch=args.branch, mode=ScanMode.PR, repo_full_name=args.repo_name,
                               pr_number=args.pr, head_sha=args.sha, requested_by="cli").model_dump(mode="json")
    if args.changed is not None:
        request_data["changed_lines"] = _parse_changed(args.changed)
    scan_id = service.submit(ScanRequest.model_validate(request_data))
    service.run(scan_id, request_data)
    doc = _print_summary(service, scan_id)
    return 0 if doc.get("status") in ("approve", "approve_with_warnings") else 3


if __name__ == "__main__":
    sys.exit(main())
