import pytest

from codeguardian.security import PathEscapeError
from codeguardian.tools import analysis_tools, repo_tools
from codeguardian.tools.builtin_rules import scan_text


def rules_hit(code, language="python"):
    return {f["rule_id"] for f in scan_text("x.py", language, code)}


@pytest.mark.parametrize("code,rule", [
    ('cur.execute(f"SELECT * FROM t WHERE a={a}")', "CG-PY-SQLI"),
    ('subprocess.run(cmd, shell=True)', "CG-PY-CMDI-SHELL"),
    ('os.system("rm " + p)', "CG-PY-CMDI-OS"),
    ('eval(user)', "CG-PY-EVAL"),
    ('pickle.loads(data)', "CG-PY-PICKLE"),
    ('yaml.load(fh)', "CG-PY-YAML-LOAD"),
    ('hashlib.md5(pw)', "CG-PY-WEAK-HASH"),
    ('requests.get(u, verify=False)', "CG-PY-TLS-VERIFY"),
    ('app.run(debug=True)', "CG-PY-FLASK-DEBUG"),
    ('AWS = "AKIAQ3EGTZK7PLMN4RWX"', "CG-SECRET-AWS"),
])
def test_rules_detect(code, rule):
    assert rule in rules_hit(code)


@pytest.mark.parametrize("code", [
    'conn.execute("SELECT * FROM t WHERE a = ?", (a,))',
    'ast.literal_eval(text)',
    'yaml.safe_load(fh)',
    'yaml.load(fh, Loader=yaml.SafeLoader)',
    'hashlib.md5(data, usedforsecurity=False)',
    'subprocess.run(["ls", path], check=True)',
    'password = os.environ["PASSWORD"]',
    '# never call eval() on input',
    'hashlib.sha1(x)  # nosec',
])
def test_rules_ignore_safe_code(code):
    assert rules_hit(code) == set()


def test_requirements_advisories():
    findings = scan_text("requirements.txt", "requirements", "pyyaml==5.3\nrequests==2.31.0\n")
    assert [f["cwe"] for f in findings] == ["CWE-1395"]
    assert "CVE-2020-14343" in findings[0]["title"]


def test_repo_tools_inventory_and_containment(workspace_repo):
    files = {f["path"] for f in repo_tools.list_files(workspace_repo)["files"]}
    assert {"app.py", "requirements.txt", "tests/test_safe_utils.py"} <= files
    with pytest.raises(PathEscapeError):
        repo_tools.read_file(workspace_repo, "../../../etc/passwd")
    with pytest.raises(PermissionError):
        repo_tools.list_files("/")


def test_clone_rejects_credentials_in_url():
    with pytest.raises(ValueError):
        repo_tools.clone_repo("https://user:pw@github.com/o/r.git", scan_id="x1")
    with pytest.raises(ValueError):
        repo_tools.clone_repo("http://github.com/o/r.git", scan_id="x2")


def test_static_analysis_normalised_output(workspace_repo):
    out = analysis_tools.run_static_analysis(workspace_repo, ["config.py"])
    assert "builtin" in out["tools_run"]
    f = out["findings"][0]
    assert set(f) >= {"rule_id", "severity", "category", "cwe", "evidence", "tool"}
    assert f["evidence"]["file_path"] == "config.py"
