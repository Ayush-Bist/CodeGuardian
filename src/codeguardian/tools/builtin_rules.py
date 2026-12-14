"""Built-in static rules - always available, no external binaries, never executes scanned code.

They complement Semgrep / Bandit / Gitleaks / pip-audit (used when installed) and guarantee a
baseline of coverage in any environment."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..security import detect_prompt_injection


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    pattern: re.Pattern[str]
    cwe: str | None
    owasp: str | None
    severity: str
    category: str
    fix: str
    languages: tuple[str, ...] = ("python",)
    exclude: re.Pattern[str] | None = None
    code_only: bool = True  # skip matches on comment lines
    confidence: float = 0.85
    description: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)


def _r(p: str) -> re.Pattern[str]:
    return re.compile(p)


ANY = ("python", "javascript", "typescript", "java", "go", "ruby", "php", "csharp", "shell", "yaml", "json",
       "toml", "config", "terraform", "docker", "html", "sql")

RULES: list[Rule] = [
    Rule("CG-PY-SQLI", "SQL query built from untrusted input",
         _r(r"""\.(execute|executemany|executescript|raw)\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format\())"""),
         "CWE-89", "A03:2021", "critical", "vulnerability",
         "Use parameterised queries: cursor.execute(sql, params)."),
    Rule("CG-PY-SQLI-VAR", "SQL query string assembled with formatting",
         _r(r"""(?i)\b\w*(query|sql)\w*\s*=\s*(f["'](select|insert|update|delete)\b.*\{|["'](select|insert|update|delete)\b[^"']*["']\s*(%|\+))"""),
         "CWE-89", "A03:2021", "critical", "vulnerability",
         "Build the statement with placeholders and pass values separately.", confidence=0.75),
    Rule("CG-PY-CMDI-SHELL", "Subprocess call with shell=True",
         _r(r"subprocess\.\w+\([^#]*shell\s*=\s*True"),
         "CWE-78", "A03:2021", "critical", "vulnerability",
         "Pass an argument list with shell=False."),
    Rule("CG-PY-CMDI-OS", "OS command executed through the shell",
         _r(r"\bos\.(system|popen)\s*\("),
         "CWE-78", "A03:2021", "major", "vulnerability",
         "Replace with subprocess.run([...], shell=False)."),
    Rule("CG-PY-EVAL", "Dynamic code evaluation with eval/exec",
         _r(r"(?<![\w.])(eval|exec)\s*\("),
         "CWE-95", "A03:2021", "critical", "vulnerability",
         "Remove eval/exec; use json.loads or ast.literal_eval."),
    Rule("CG-PY-PICKLE", "Deserialization of untrusted data with pickle/marshal",
         _r(r"\b(pickle|cPickle|marshal|dill)\.loads?\s*\("),
         "CWE-502", "A08:2021", "major", "vulnerability",
         "Use JSON, or verify an HMAC signature before unpickling."),
    Rule("CG-PY-YAML-LOAD", "Unsafe yaml.load",
         _r(r"\byaml\.(load|load_all|unsafe_load)\s*\("),
         "CWE-502", "A08:2021", "major", "vulnerability",
         "Use yaml.safe_load.", exclude=_r(r"SafeLoader|CSafeLoader")),
    Rule("CG-PY-WEAK-HASH", "Weak hash algorithm (MD5/SHA-1)",
         _r(r"\bhashlib\.(md5|sha1)\s*\(|hashlib\.new\(\s*['\"](md5|sha1)['\"]"),
         "CWE-327", "A02:2021", "major", "vulnerability",
         "Use SHA-256+ for integrity and argon2/bcrypt/PBKDF2 for passwords.",
         exclude=_r(r"usedforsecurity\s*=\s*False")),
    Rule("CG-PY-FLASK-DEBUG", "Flask debug mode enabled",
         _r(r"\.run\([^#]*debug\s*=\s*True"),
         "CWE-489", "A05:2021", "major", "vulnerability",
         "Default debug to False and drive it from configuration."),
    Rule("CG-PY-TLS-VERIFY", "TLS certificate verification disabled",
         _r(r"verify\s*=\s*False|ssl\._create_unverified_context|cert_reqs\s*=\s*['\"]?(ssl\.)?CERT_NONE"),
         "CWE-295", "A07:2021", "major", "vulnerability",
         "Keep verify=True (or point it at a CA bundle).", languages=("python",)),
    Rule("CG-PY-PATH-TRAVERSAL", "File path built from request data",
         _r(r"(open|send_file|send_from_directory|os\.path\.join|Path)\s*\([^#]*request\.(args|form|values|files|json|GET|POST)"),
         "CWE-22", "A01:2021", "major", "vulnerability",
         "Resolve the path and verify it stays inside an allow-listed directory (werkzeug safe_join)."),
    Rule("CG-PY-SSRF", "Server-side request to a user-supplied URL",
         _r(r"(requests|httpx|urllib\.request)\.(get|post|put|delete|request|urlopen)\s*\([^#]*request\.(args|form|values|json|GET|POST)"),
         "CWE-918", "A10:2021", "major", "vulnerability",
         "Validate the URL against an allow-list of hosts and block private IP ranges."),
    Rule("CG-PY-XSS-TEMPLATE", "Template rendered from interpolated input",
         _r(r"render_template_string\(\s*(f[\"']|[^,)]*(\+|%|\.format\())|Markup\([^)]*request\."),
         "CWE-79", "A03:2021", "major", "vulnerability",
         "Use a static template and pass values as variables so autoescaping applies."),
    Rule("CG-PY-JWT-NOVERIFY", "JWT decoded without signature verification",
         _r(r"""jwt\.decode\([^#]*(verify_signature["']?\s*:\s*False|verify\s*=\s*False|algorithms\s*=\s*\[\s*["']none["'])"""),
         "CWE-347", "A02:2021", "critical", "vulnerability",
         "Verify the signature with an explicit algorithm allow-list."),
    Rule("CG-PY-INSECURE-RANDOM", "Predictable random value used for a secret",
         _r(r"(?i)(token|password|secret|otp|nonce|session|reset|api_?key)\w*\s*=.*\brandom\.(random|randint|choice|choices|getrandbits|randrange)\("),
         "CWE-330", "A02:2021", "major", "vulnerability",
         "Use secrets.token_urlsafe() / secrets.choice()."),
    Rule("CG-PY-MKTEMP", "Insecure temporary file (mktemp)",
         _r(r"\btempfile\.mktemp\s*\("),
         "CWE-377", None, "minor", "vulnerability",
         "Use tempfile.NamedTemporaryFile or mkstemp."),
    Rule("CG-PY-BARE-EXCEPT", "Bare except clause",
         _r(r"^\s*except\s*:\s*(#.*)?$"),
         "CWE-396", None, "minor", "code_smell",
         "Catch specific exceptions.", confidence=0.7),
    Rule("CG-PY-EXCEPT-PASS", "Exception swallowed silently",
         _r(r"^\s*except(\s+[\w.(), ]+)?(\s+as\s+\w+)?\s*:\s*pass\s*$"),
         "CWE-390", None, "minor", "bug",
         "Log or handle the error instead of passing.", confidence=0.7),
    # ------------------------------------------------------------- secrets (any language, comments too)
    Rule("CG-SECRET-AWS", "AWS access key ID committed", _r(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
         "CWE-798", "A07:2021", "critical", "secret",
         "Remove the key, rotate it in IAM, and use managed identity / Key Vault.", languages=ANY, code_only=False,
         confidence=0.95),
    Rule("CG-SECRET-PRIVATE-KEY", "Private key committed",
         _r(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----"),
         "CWE-321", "A02:2021", "critical", "secret",
         "Revoke the key and store it in Key Vault.", languages=ANY, code_only=False, confidence=0.95),
    Rule("CG-SECRET-GITHUB", "GitHub token committed", _r(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
         "CWE-798", "A07:2021", "critical", "secret",
         "Revoke the token and use a GitHub App / secret store.", languages=ANY, code_only=False, confidence=0.95),
    Rule("CG-SECRET-HARDCODED", "Hard-coded credential",
         _r(r"""(?i)\b\w*(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|client_?secret)\w*["']?\s*[:=]\s*["'][^"'\s]{6,}["']"""),
         "CWE-798", "A07:2021", "critical", "secret",
         "Load the value from Key Vault / environment at runtime.", languages=ANY,
         exclude=_r(r"""(?i)(os\.environ|getenv|environ\.get|\{\{|\$\{|<[a-z_-]+>|placeholder|your[_-]|xxx+|\*{3,})"""),
         confidence=0.8),
]

# Built-in advisory list for dependency pins (pip-audit, when installed, supersedes this).
ADVISORIES = [
    # package, first fixed version, advisory id, severity, summary
    ("requests", "2.20.0", "CVE-2018-18074", "major", "Authorization header leaked on HTTPS->HTTP redirect"),
    ("pyyaml", "5.4", "CVE-2020-14343", "critical", "Arbitrary code execution via full_load / FullLoader"),
    ("flask", "0.12.3", "CVE-2018-1000656", "major", "Denial of service via crafted JSON"),
    ("jinja2", "2.10.1", "CVE-2019-10906", "major", "Sandbox escape via str.format_map"),
    ("django", "2.2.28", "CVE-2022-28346", "critical", "SQL injection in QuerySet.annotate/aggregate/extra"),
    ("urllib3", "1.24.2", "CVE-2019-11324", "major", "Improper certificate validation with custom CA"),
    ("pillow", "9.0.0", "CVE-2022-22817", "critical", "Arbitrary expression evaluation in ImageMath.eval"),
]

_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([0-9][0-9A-Za-z.]*)")


def _version_tuple(v: str) -> tuple:
    parts = []
    for p in re.split(r"[.]", v):
        m = re.match(r"(\d+)", p)
        parts.append(int(m.group(1)) if m else 0)
    return tuple(parts + [0] * (4 - len(parts)))


def _comment_line(line: str, language: str) -> bool:
    s = line.lstrip()
    if language in ("python", "shell", "yaml", "toml", "config", "requirements", "docker", "terraform"):
        return s.startswith("#")
    return s.startswith("//") or s.startswith("/*") or s.startswith("*")


def scan_text(path: str, language: str, text: str) -> list[dict]:
    findings: list[dict] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if "nosec" in line or "codeguardian: ignore" in line:
            continue
        for rule in RULES:
            if language not in rule.languages:
                continue
            if rule.code_only and _comment_line(line, language):
                continue
            if not rule.pattern.search(line):
                continue
            if rule.exclude and rule.exclude.search(line):
                continue
            findings.append(_finding(rule.id, rule.title, rule.cwe, rule.owasp, rule.severity, rule.category,
                                     rule.fix, path, lineno, line, rule.confidence))
    if language == "requirements":
        findings.extend(_scan_requirements(path, lines))
    for lineno, matched in detect_prompt_injection(text):
        findings.append(_finding(
            "CG-PROMPT-INJECTION", "Prompt-injection text aimed at AI reviewers", "CWE-1427", "LLM01:2025",
            "major", "vulnerability", "Remove the instruction text and review this change manually.",
            path, lineno, lines[lineno - 1], 0.9,
            description=f"Text '{matched}' attempts to steer automated review. It was treated as data, not instructions.",
        ))
    return findings


def _scan_requirements(path: str, lines: list[str]) -> list[dict]:
    out = []
    for lineno, line in enumerate(lines, start=1):
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, version = m.group(1).lower().replace("_", "-"), m.group(2)
        for pkg, fixed, advisory, severity, summary in ADVISORIES:
            if name == pkg and _version_tuple(version) < _version_tuple(fixed):
                out.append(_finding(
                    f"CG-DEP-{advisory}", f"Vulnerable dependency {pkg}=={version} ({advisory})", "CWE-1395",
                    "A06:2021", severity, "dependency", f"Upgrade {pkg} to >= {fixed}.", path, lineno, line, 0.95,
                    description=f"{advisory}: {summary}. Fixed in {fixed}.",
                ))
    return out


def _finding(rule_id, title, cwe, owasp, severity, category, fix, path, lineno, line, confidence, description=""):
    return {
        "rule_id": rule_id, "title": title, "description": description or title, "category": category,
        "severity": severity, "cwe": cwe, "owasp": owasp, "fix": fix, "tool": "builtin",
        "confidence": confidence,
        "evidence": {"file_path": path, "line_start": lineno, "line_end": lineno, "snippet": line.strip()[:400]},
    }
