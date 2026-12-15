"""analysis-mcp: run static analysers and return normalised findings (Shared Finding Schema dicts).

Built-in rules always run. Semgrep, Bandit, pip-audit, Gitleaks and Ruff run when their binaries are
on PATH. No analyser executes the scanned code: pip-audit runs with --no-deps --disable-pip so it
never builds packages from the repository."""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..config import get_settings
from .builtin_rules import scan_text
from .repo_tools import _repo_root, list_files

log = logging.getLogger(__name__)

SEVERITY_MAP = {
    "semgrep": {"ERROR": "critical", "WARNING": "major", "INFO": "minor"},
    "bandit": {"HIGH": "critical", "MEDIUM": "major", "LOW": "minor"},
}
BANDIT_SECRET_RULES = {"B105", "B106", "B107"}
RUFF_SELECT ="F821,F811,F823,B006,B008,B015,B018,E722"


def _which(name: str) -> str | None:
    """Find an analyser on PATH, next to the running interpreter (an un-activated virtualenv), or in an
    isolated tool environment under .tools/<name>/ (semgrep pins dependencies that clash with ours)."""
    from ..config import PROJECT_ROOT

    extra = [Path(sys.executable).parent, *(PROJECT_ROOT / ".tools").glob("*/Scripts"), *(PROJECT_ROOT / ".tools").glob("*/bin")]
    return shutil.which(name) or shutil.which(name, path=os.pathsep.join(str(p) for p in extra))


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    cmd = [_which(cmd[0]) or cmd[0], *cmd[1:]]
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          timeout=get_settings().tool_timeout_s, check=False)


def _line(root: Path, rel: str, lineno: int) -> str:
    try:
        lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[lineno - 1].strip()[:400] if 0 < lineno <= len(lines) else ""
    except OSError:
        return ""


def _rel(root: Path, path: str) -> str:
    p = Path(path)
    try:
        return (p.resolve().relative_to(root) if p.is_absolute() else p).as_posix().removeprefix("./")
    except ValueError:
        return p.as_posix()


def _mk(root, rel, line, *, rule_id, title, severity, category, cwe=None, owasp=None, tool, description="", fix="", confidence=0.8):
    return {
        "rule_id": rule_id, "title": title, "description": description or title, "severity": severity,
        "category": category, "cwe": cwe, "owasp": owasp, "fix": fix, "tool": tool, "confidence": confidence,
        "evidence": {"file_path": rel, "line_start": max(1, line), "line_end": max(1, line),
                     "snippet": _line(root, rel, max(1, line))},
    }


# --------------------------------------------------------------------------- external tools


def _semgrep(root: Path, files: list[str]) -> list[dict]:
    proc = _run(["semgrep", "scan", "--config", get_settings().semgrep_config, "--json", "--quiet",
                 "--metrics=off", "--disable-version-check", *files], root)
    if not proc.stdout.strip():
        raise RuntimeError((proc.stderr.strip().splitlines() or ["semgrep produced no output"])[-1][:200])
    data = json.loads(proc.stdout)
    out = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        cwe = (meta.get("cwe") or [None])[0]
        owasp = next((o.split(" ")[0] for o in (meta.get("owasp") or []) if "2021" in o), None)
        rel = _rel(root, r["path"])
        out.append(_mk(root, rel, r["start"]["line"], rule_id=f"semgrep:{r['check_id'].split('.')[-1]}",
                       title=r.get("extra", {}).get("message", r["check_id"])[:160],
                       severity=SEVERITY_MAP["semgrep"].get(r.get("extra", {}).get("severity"), "minor"),
                       category="vulnerability", cwe=cwe.split(":")[0] if cwe else None, owasp=owasp, tool="semgrep"))
    return out


def _bandit(root: Path, files: list[str]) -> list[dict]:
    py = [f for f in files if f.endswith(".py")]
    if not py:
        return []
    proc = _run(["bandit", "-f", "json", "-q", *py], root)
    data = json.loads(proc.stdout or "{}")
    out = []
    for r in data.get("results", []):
        cwe = r.get("issue_cwe", {}).get("id")
        cwe_id, category = (f"CWE-{cwe}" if cwe else None), "vulnerability"
        if r["test_id"] in BANDIT_SECRET_RULES:  # hardcoded password: same class as the secret scanners
            cwe_id, category = "CWE-798", "secret"
        out.append(_mk(root, _rel(root, r["filename"]), r["line_number"], rule_id=f"bandit:{r['test_id']}",
                       title=r["issue_text"][:160], severity=SEVERITY_MAP["bandit"].get(r["issue_severity"], "minor"),
                       category=category, cwe=cwe_id, tool="bandit",
                       confidence={"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.5}.get(r.get("issue_confidence"), 0.6)))
    return out


def _gitleaks(root: Path, files: list[str]) -> list[dict]:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        _run(["gitleaks", "detect", "--no-git", "--redact", "--no-banner", "--source", ".",
              "--report-format", "json", "--report-path", str(report)], root)
        data = json.loads(report.read_text() or "[]") if report.exists() else []
    wanted = set(files)
    out = []
    for r in data:
        rel = _rel(root, r["File"])
        if wanted and rel not in wanted:
            continue
        out.append(_mk(root, rel, r.get("StartLine", 1), rule_id=f"gitleaks:{r.get('RuleID')}",
                       title=f"Secret detected: {r.get('Description', r.get('RuleID'))}", severity="critical",
                       category="secret", cwe="CWE-798", owasp="A07:2021", tool="gitleaks", confidence=0.9,
                       fix="Remove the secret, rotate it, and load it from Key Vault."))
    return out


def _ruff(root: Path, files: list[str]) -> list[dict]:
    py = [f for f in files if f.endswith(".py")]
    if not py:
        return []
    proc = _run(["ruff", "check", "--no-cache", "--isolated", "--output-format", "json", "--select", RUFF_SELECT, *py], root)
    out = []
    for r in json.loads(proc.stdout or "[]"):
        code = r.get("code") or "ruff"
        severity, category = ("major", "error") if code.startswith("F8") else ("minor", "bug" if code.startswith("B") else "code_smell")
        out.append(_mk(root, _rel(root, r["filename"]), r["location"]["row"], rule_id=f"ruff:{code}",
                       title=r["message"][:160], severity=severity, category=category,
                       cwe="CWE-396" if code == "E722" else None, tool="ruff", confidence=0.9))
    return out


def _pip_audit(root: Path, files: list[str]) -> list[dict]:
    out = []
    for req in [f for f in files if Path(f).name.startswith("requirements") and f.endswith(".txt")]:
        proc = _run(["pip-audit", "-r", req, "--no-deps", "--disable-pip", "--format", "json",
                     "--progress-spinner", "off"], root)
        data = json.loads(proc.stdout or "{}")
        lines = (root / req).read_text(encoding="utf-8", errors="replace").splitlines()
        for dep in data.get("dependencies", []):
            for vuln in dep.get("vulns", []):
                lineno = next((i for i, ln in enumerate(lines, 1) if ln.lower().startswith(dep["name"].lower())), 1)
                fixed = ", ".join(vuln.get("fix_versions") or []) or "a patched release"
                out.append(_mk(root, req, lineno, rule_id=f"pip-audit:{vuln['id']}",
                               title=f"Vulnerable dependency {dep['name']}=={dep['version']} ({vuln['id']})",
                               description=(vuln.get("description") or "")[:500], severity="major",
                               category="dependency", cwe="CWE-1395", owasp="A06:2021", tool="pip-audit",
                               fix=f"Upgrade {dep['name']} to {fixed}.", confidence=0.95))
    return out


EXTERNAL = {"semgrep": _semgrep, "bandit": _bandit, "gitleaks": _gitleaks, "ruff": _ruff, "pip-audit": _pip_audit}


def run_static_analysis(repo_path: str, files: list[str] | None = None, tools: list[str] | None = None) -> dict[str, Any]:
    """Run built-in rules plus every available external analyser over `files` (default: all files)."""
    root = _repo_root(repo_path)
    inventory = {f["path"]: f for f in list_files(repo_path)["files"]}
    targets = [f for f in (files or list(inventory)) if f in inventory]
    findings: list[dict] = []
    tools_run, errors = ["builtin"], []
    if tools is None:
        tools = get_settings().analysers

    for rel in targets:
        text = (root / rel).read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_text(rel, inventory[rel]["language"], text))

    for name, runner in EXTERNAL.items():
        if tools is not None and name not in tools:
            continue
        if _which(name) is None:
            continue
        try:
            findings.extend(runner(root, targets))
            tools_run.append(name)
        except Exception as exc:  # one analyser failing must not hide the others
            log.warning("%s failed: %s", name, exc)
            errors.append(f"{name}: {type(exc).__name__}: {str(exc)[:200]}")

    return {"findings": findings, "tools_run": tools_run, "errors": errors, "files": len(targets)}


def available_tools() -> dict[str, Any]:
    return {"builtin": True, **{name: _which(name) is not None for name in EXTERNAL}}


TOOLS = {"run_static_analysis": run_static_analysis, "available_tools": available_tools}
