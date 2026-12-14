"""repo-mcp: clone_repo, list_files, read_file, search_code, get_file_hash."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..config import get_settings
from ..security import safe_join

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".mypy_cache",
             ".pytest_cache", ".idea", ".vscode", "site-packages", ".codeguardian"}
LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".sh": "shell",
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".toml": "toml", ".cfg": "config", ".ini": "config",
    ".env": "config", ".tf": "terraform", ".sql": "sql", ".html": "html",
}
SPECIAL_FILES = {"requirements.txt": "requirements", "dockerfile": "docker", "pipfile": "config"}
SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _workspace_root() -> Path:
    return get_settings().workspace_dir


def _repo_root(repo_path: str) -> Path:
    """Every repo path handed to a tool must live inside the workspace."""
    root = Path(repo_path).resolve()
    workspace = _workspace_root().resolve()
    if workspace not in root.parents:
        raise PermissionError(f"repo_path outside workspace: {repo_path}")
    return root


def _language(path: Path) -> str | None:
    name = path.name.lower()
    if name in SPECIAL_FILES:
        return SPECIAL_FILES[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return "requirements"
    return LANGUAGES.get(path.suffix.lower())


def _git(args: list[str], cwd: Path | None = None, extra_env: dict[str, str] | None = None) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", **(extra_env or {})}
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, text=True,
        timeout=get_settings().tool_timeout_s, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {result.stderr.strip()[:300]}")
    return result.stdout.strip()


def clone_repo(repo_url: str, branch: str = "main", scan_id: str = "adhoc") -> dict[str, Any]:
    """Shallow-clone a repository (or copy a local directory in dev mode) into the scan workspace."""
    settings = get_settings()
    if not SCAN_ID_RE.match(scan_id):
        raise ValueError("invalid scan_id")
    dest = _workspace_root() / scan_id / "repo"
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)

    local = Path(repo_url)
    if not urlparse(repo_url).scheme or local.exists():
        if not settings.allow_local_repos:
            raise PermissionError("local repositories are disabled (CG_ALLOW_LOCAL_REPOS=false)")
        if not local.is_dir():
            raise FileNotFoundError(f"local repository not found: {repo_url}")
        shutil.copytree(local, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS), symlinks=True)
        commit = None
        if (local / ".git").exists():
            try:
                commit = _git(["rev-parse", "HEAD"], cwd=local)
            except RuntimeError:
                commit = None
        return {"repo_path": str(dest), "commit": commit, "source": "local"}

    parsed = urlparse(repo_url)
    if parsed.scheme != "https" or parsed.username or parsed.password:
        raise ValueError("only https clone URLs without embedded credentials are allowed")
    if not re.match(r"^[\w./-]{1,200}$", branch) or branch.startswith("-"):
        raise ValueError("invalid branch name")

    git_args = ["-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never"]
    if settings.github_token and parsed.hostname and parsed.hostname.endswith("github.com"):
        basic = base64.b64encode(f"x-access-token:{settings.github_token}".encode()).decode()
        git_args += ["-c", f"http.extraHeader=Authorization: Basic {basic}"]
    _git([*git_args, "clone", "--depth", "1", "--no-tags", "--single-branch", "--branch", branch, "--", repo_url, str(dest)])
    commit = _git(["rev-parse", "HEAD"], cwd=dest)
    shutil.rmtree(dest / ".git", ignore_errors=True)  # analysers never need history; keeps tokens off disk
    return {"repo_path": str(dest), "commit": commit, "source": "git"}


def list_files(repo_path: str) -> dict[str, Any]:
    """Inventory of scannable text files: path, language, size, line count, sha256."""
    settings = get_settings()
    root = _repo_root(repo_path)
    files, skipped = [], 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            language = _language(path)
            if language is None or path.is_symlink():
                continue
            size = path.stat().st_size
            if size > settings.max_file_bytes:
                skipped += 1
                continue
            data = path.read_bytes()
            if b"\x00" in data[:4096]:
                continue
            files.append({
                "path": path.relative_to(root).as_posix(),
                "language": language,
                "size": size,
                "lines": data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
            if len(files) >= settings.max_files:
                return {"files": files, "skipped": skipped, "truncated": True}
    return {"files": files, "skipped": skipped, "truncated": False}


def read_file(repo_path: str, file_path: str, start_line: int | None = None, end_line: int | None = None) -> dict[str, Any]:
    """Read a file (optionally a 1-based inclusive line range) from the repository."""
    path = safe_join(_repo_root(repo_path), file_path)
    if not path.is_file():
        raise FileNotFoundError(file_path)
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    if start_line or end_line:
        s = max(1, start_line or 1)
        e = min(len(lines), end_line or len(lines))
        return {"file_path": file_path, "start_line": s, "end_line": e, "total_lines": len(lines),
                "content": "\n".join(lines[s - 1 : e])}
    return {"file_path": file_path, "start_line": 1, "end_line": len(lines), "total_lines": len(lines), "content": text}


def search_code(repo_path: str, pattern: str, literal: bool = True, max_results: int = 100) -> dict[str, Any]:
    """Search the repository for a literal string or regular expression."""
    root = _repo_root(repo_path)
    regex = re.compile(re.escape(pattern) if literal else pattern)
    matches = []
    for info in list_files(repo_path)["files"]:
        text = (root / info["path"]).read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                matches.append({"file_path": info["path"], "line": lineno, "text": line.strip()[:300]})
                if len(matches) >= max_results:
                    return {"matches": matches, "truncated": True}
    return {"matches": matches, "truncated": False}


def get_file_hash(repo_path: str, file_path: str) -> dict[str, Any]:
    path = safe_join(_repo_root(repo_path), file_path)
    return {"file_path": file_path, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def cleanup_workspace(scan_id: str) -> dict[str, Any]:
    if not SCAN_ID_RE.match(scan_id):
        raise ValueError("invalid scan_id")
    target = _workspace_root() / scan_id
    shutil.rmtree(target, ignore_errors=True)
    return {"removed": str(target)}


TOOLS = {
    "clone_repo": clone_repo,
    "list_files": list_files,
    "read_file": read_file,
    "search_code": search_code,
    "get_file_hash": get_file_hash,
    "cleanup_workspace": cleanup_workspace,
}
