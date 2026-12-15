from fastapi.testclient import TestClient

from codeguardian import runtime
from codeguardian.agents import code_validation, repo_scanner, report_generator, report_validation
from codeguardian.schema import Category, Evidence, Finding, Severity


def candidate(path, line, snippet, cwe="CWE-89", tool="builtin", confidence=0.9):
    return Finding(rule_id="r", title="SQL injection", category=Category.VULNERABILITY, severity=Severity.MAJOR,
                   cwe=cwe, tool=tool, confidence=confidence,
                   evidence=Evidence(file_path=path, line_start=line, snippet=snippet)).model_dump(mode="json")


def test_llm_findings_must_be_grounded():
    lines = ["import os", "os.system(cmd)", "print('x')"]
    good = repo_scanner.ground_llm_finding({"title": "cmd", "line": 1, "snippet": "os.system(cmd)", "cwe": "CWE-78"}, "a.py", lines)
    assert good and good["evidence"]["line_start"] == 2  # snapped to the real line
    assert repo_scanner.ground_llm_finding({"title": "x", "line": 3, "snippet": "invented()"}, "a.py", lines) is None
    assert repo_scanner.ground_llm_finding({"title": "x", "line": 99, "snippet": "print('x')"}, "a.py", lines) is None
    bad_cwe = repo_scanner.ground_llm_finding({"title": "x", "line": 3, "snippet": "print('x')", "cwe": "CVE-2099-1"}, "a.py", lines)
    assert bad_cwe["cwe"] is None


def test_code_validation_rejects_hallucinated_evidence(workspace_repo):
    findings = [
        candidate("app.py", 23, "cur.execute(f\"SELECT id, email FROM users WHERE name = '{name}'\")"),
        candidate("app.py", 23, "something_not_in_the_file()"),
        candidate("missing.py", 1, "x"),
        candidate("app.py", 9999, "x"),
    ]
    out = code_validation.validate_findings({"repo": "o/r", "repo_path": workspace_repo, "findings": findings})
    statuses = [f["status"] for f in out["findings"]]
    assert statuses == ["confirmed", "rejected", "rejected", "rejected"]
    assert out["findings"][0]["severity"] == "critical"  # CWE-89 baseline


def test_feedback_memory_suppresses_accepted_false_positive(workspace_repo):
    f = Finding.model_validate(candidate("app.py", 69, "return str(eval(expression))", cwe="CWE-95"))
    runtime.feedback_memory().add_false_positive("o/r", f, "alice", "sandboxed calculator")
    out = code_validation.validate_findings({"repo": "o/r", "repo_path": workspace_repo,
                                             "findings": [f.model_dump(mode="json")]})
    assert out["findings"][0]["status"] == "rejected"
    assert "feedback memory" in out["findings"][0]["validation_note"]


def test_report_validation_catches_defects_and_rebuild_fixes_them(workspace_repo):
    inventory = runtime.tool_client().call("repo", "list_files", repo_path=workspace_repo)["files"]
    confirmed = [dict(candidate("app.py", 23, "cur.execute(f\"SELECT id, email FROM users WHERE name = '{name}'\")"),
                      status="confirmed")]
    built = report_generator.build_report({"scan_id": "s1", "repo": "o/r", "mode": "full", "findings": confirmed})["report"]
    assert report_validation.validate_report({"report": built, "repo_path": workspace_repo, "inventory": inventory})["valid"]

    # Corrupt the report the way a hallucinating model would.
    bad = dict(built)
    bad_finding = dict(built["findings"][0], id="f_fake", fix="", citations=[],
                       evidence={"file_path": "app.py", "line_start": 5000, "snippet": "x"})
    bad["findings"] = built["findings"] + [bad_finding]
    result = report_validation.validate_report({"report": bad, "repo_path": workspace_repo, "inventory": inventory})
    codes = {d["code"] for d in result["defects"]}
    assert not result["valid"] and {"line_out_of_range", "summary_mismatch"} <= codes

    rebuilt = report_generator.build_report({"scan_id": "s1", "repo": "o/r", "mode": "full",
                                             "findings": bad["findings"], "defects": result["defects"]})["report"]
    assert report_validation.validate_report({"report": rebuilt, "repo_path": workspace_repo, "inventory": inventory})["valid"]
    assert len(rebuilt["findings"]) == 1


def test_a2a_agent_service_card_and_task(workspace_repo):
    client = TestClient(repo_scanner.create_app())
    card = client.get("/.well-known/agent.json").json()
    assert card["name"] == "repo-scanner-agent"
    assert {s["id"] for s in card["skills"]} == {"scan_files", "scan_diff"}
    resp = client.post("/a2a", json={"jsonrpc": "2.0", "id": "1", "method": "tasks/send",
                                     "params": {"skill": "scan_files", "input": {"repo_path": workspace_repo, "files": ["auth.py"]}}})
    result = resp.json()["result"]
    assert result["status"] == "completed"
    assert result["output"]["findings"][0]["cwe"] == "CWE-347"
    unknown = client.post("/a2a", json={"jsonrpc": "2.0", "id": "2", "method": "tasks/send", "params": {"skill": "nope"}})
    assert unknown.json()["error"]["code"] == -32601


def test_a2a_shared_token_enforced(monkeypatch):
    monkeypatch.setenv("A2A_SHARED_TOKEN", "internal-token")
    runtime.reset()
    client = TestClient(repo_scanner.create_app())
    body = {"jsonrpc": "2.0", "id": "1", "method": "tasks/send", "params": {"skill": "nope"}}
    assert client.post("/a2a", json=body).status_code == 401
    assert client.post("/a2a", json=body, headers={"Authorization": "Bearer internal-token"}).status_code == 200


def test_same_defect_from_several_tools_merges_into_one_finding():
    def mk(tool, rule, cwe, severity):
        return Finding(rule_id=rule, title=rule, description=rule, severity=severity, category=Category.VULNERABILITY,
                       cwe=cwe, tool=tool, evidence=Evidence(file_path="app.py", line_start=23, snippet="q"))

    merged = report_generator._merge([mk("builtin", "CG-PY-SQLI", "CWE-89", Severity.CRITICAL),
                                      mk("semgrep", "semgrep:tainted-sql-string", "CWE-704", Severity.MAJOR),
                                      mk("bandit", "bandit:B608", "CWE-89", Severity.MAJOR)])
    assert len(merged) == 1
    assert merged[0].rule_id == "CG-PY-SQLI" and merged[0].tools == ["bandit", "builtin", "semgrep"]


def test_informational_import_advisories_are_rejected():
    f = Finding(rule_id="bandit:B404", title="subprocess import", description="", severity=Severity.MINOR,
                category=Category.VULNERABILITY, cwe="CWE-78", tool="bandit",
                evidence=Evidence(file_path="app.py", line_start=1, snippet="import subprocess"))
    assert "informational" in code_validation._known_false_positive(f, "import subprocess", is_test=False)


def test_taint_source_report_folds_into_builtin_sink_but_builtins_stay_separate():
    def mk(tool, rule, line, cwe="CWE-89", category=Category.VULNERABILITY):
        return Finding(rule_id=rule, title=rule, description=rule, severity=Severity.CRITICAL, category=category,
                       cwe=cwe, tool=tool, evidence=Evidence(file_path="app.py", line_start=line, snippet="x"))

    merged = report_generator._merge([mk("builtin", "CG-PY-SQLI", 23), mk("semgrep", "semgrep:sqli", 21)])
    assert [(f.rule_id, f.tools) for f in merged] == [("CG-PY-SQLI", ["builtin", "semgrep"])]

    secrets = [mk("builtin", f"CG-SECRET-{n}", n, "CWE-798", Category.SECRET) for n in (4, 5, 6)]
    assert len(report_generator._merge(secrets)) == 3


def test_adjacent_dependency_findings_never_fold():
    def dep(tool, line, pkg):
        return Finding(rule_id=f"{tool}:{pkg}", title=pkg, description=pkg, severity=Severity.MAJOR,
                       category=Category.DEPENDENCY, cwe="CWE-1395", tool=tool,
                       evidence=Evidence(file_path="requirements.txt", line_start=line, snippet=pkg))

    assert len(report_generator._merge([dep("builtin", 4, "jinja2"), dep("pip-audit", 5, "pyjwt")])) == 2
