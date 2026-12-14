"""github-mcp: get_pr_files, get_pr_diff, check runs, reviews, comments.

Read operations use GITHUB_TOKEN (read-only scan scope); writes use GITHUB_WRITE_TOKEN when set.
Without any token the write tools run in dry-run mode and return what they *would* have posted,
which keeps local runs and tests side-effect free."""

from __future__ import annotations

import logging
import re
from typing import Any

import httpx

from ..config import get_settings
from ..security import mask_secrets

log = logging.getLogger(__name__)
REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)
MAX_COMMENT = 60000


def _check_repo(repo_full_name: str) -> None:
    if not REPO_RE.match(repo_full_name or ""):
        raise ValueError(f"invalid repository name: {repo_full_name!r}")


def _client(write: bool = False) -> httpx.Client | None:
    s = get_settings()
    token = (s.github_write_token or s.github_token) if write else s.github_token
    if not token:
        return None
    return httpx.Client(
        base_url=s.github_api_url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "codeguardian-ai"},
        timeout=30,
    )


def changed_line_ranges(patch: str | None) -> list[list[int]]:
    """Added/modified line ranges (new-file numbering) from a unified diff hunk header list."""
    ranges = []
    for m in HUNK_RE.finditer(patch or ""):
        start, count = int(m.group(1)), int(m.group(2) or 1)
        if count:
            ranges.append([start, start + count - 1])
    return ranges


def get_pr_files(repo_full_name: str, pr_number: int) -> dict[str, Any]:
    _check_repo(repo_full_name)
    client = _client()
    if client is None:
        raise RuntimeError("GITHUB_TOKEN is required to read pull request files")
    files, page = [], 1
    with client:
        while True:
            resp = client.get(f"/repos/{repo_full_name}/pulls/{int(pr_number)}/files", params={"per_page": 100, "page": page})
            resp.raise_for_status()
            batch = resp.json()
            for f in batch:
                files.append({
                    "filename": f["filename"], "status": f["status"], "additions": f.get("additions", 0),
                    "deletions": f.get("deletions", 0),
                    "changed_lines": None if f["status"] == "added" else changed_line_ranges(f.get("patch")),
                })
            if len(batch) < 100 or page >= 30:
                break
            page += 1
    return {"files": files}


def get_pr_diff(repo_full_name: str, pr_number: int) -> dict[str, Any]:
    _check_repo(repo_full_name)
    client = _client()
    if client is None:
        raise RuntimeError("GITHUB_TOKEN is required to read pull request diffs")
    with client:
        resp = client.get(f"/repos/{repo_full_name}/pulls/{int(pr_number)}",
                          headers={"Accept": "application/vnd.github.v3.diff"})
        resp.raise_for_status()
        return {"diff": resp.text}


def create_check_run(repo_full_name: str, head_sha: str, status: str = "in_progress", details_url: str | None = None) -> dict[str, Any]:
    _check_repo(repo_full_name)
    payload = {"name": get_settings().check_run_name, "head_sha": head_sha, "status": status,
               "output": {"title": "Security scan in progress", "summary": "CodeGuardian AI is reviewing this change."}}
    if details_url:
        payload["details_url"] = details_url
    client = _client(write=True)
    if client is None:
        return {"dry_run": True, "id": None, "payload": payload}
    with client:
        resp = client.post(f"/repos/{repo_full_name}/check-runs", json=payload)
        resp.raise_for_status()
        return {"id": resp.json()["id"], "dry_run": False}


def complete_check_run(repo_full_name: str, check_run_id: int | None, head_sha: str, conclusion: str,
                       title: str, summary: str, details_url: str | None = None) -> dict[str, Any]:
    _check_repo(repo_full_name)
    payload: dict[str, Any] = {
        "name": get_settings().check_run_name, "head_sha": head_sha, "status": "completed", "conclusion": conclusion,
        "output": {"title": title[:250], "summary": mask_secrets(summary)[:MAX_COMMENT]},
    }
    if details_url:
        payload["details_url"] = details_url
    client = _client(write=True)
    if client is None:
        return {"dry_run": True, "payload": payload}
    with client:
        if check_run_id:
            resp = client.patch(f"/repos/{repo_full_name}/check-runs/{int(check_run_id)}", json=payload)
        else:
            resp = client.post(f"/repos/{repo_full_name}/check-runs", json=payload)
        resp.raise_for_status()
        return {"id": resp.json()["id"], "dry_run": False}


def post_review(repo_full_name: str, pr_number: int, event: str, body: str,
                comments: list[dict[str, Any]] | None = None, commit_id: str | None = None) -> dict[str, Any]:
    """Submit a PR review. event: APPROVE | REQUEST_CHANGES | COMMENT. comments: [{path, line, body}]."""
    _check_repo(repo_full_name)
    if event not in {"APPROVE", "REQUEST_CHANGES", "COMMENT"}:
        raise ValueError("invalid review event")
    payload: dict[str, Any] = {"event": event, "body": mask_secrets(body)[:MAX_COMMENT]}
    if commit_id:
        payload["commit_id"] = commit_id
    if comments:
        payload["comments"] = [
            {"path": c["path"], "line": int(c["line"]), "side": "RIGHT", "body": mask_secrets(c["body"])[:4000]}
            for c in comments[:30]
        ]
    client = _client(write=True)
    if client is None:
        return {"dry_run": True, "payload": payload}
    with client:
        url = f"/repos/{repo_full_name}/pulls/{int(pr_number)}/reviews"
        resp = client.post(url, json=payload)
        if resp.status_code == 422 and payload.get("comments"):
            # inline comments outside the diff are rejected - retry with the summary only
            payload.pop("comments")
            resp = client.post(url, json=payload)
        if resp.status_code == 422 and event == "APPROVE":
            # e.g. a token cannot approve its own PR - fall back to a comment review
            payload["event"] = "COMMENT"
            resp = client.post(url, json=payload)
        resp.raise_for_status()
        return {"id": resp.json().get("id"), "event": payload["event"], "dry_run": False}


def post_comment(repo_full_name: str, pr_number: int, body: str) -> dict[str, Any]:
    _check_repo(repo_full_name)
    payload = {"body": mask_secrets(body)[:MAX_COMMENT]}
    client = _client(write=True)
    if client is None:
        return {"dry_run": True, "payload": payload}
    with client:
        resp = client.post(f"/repos/{repo_full_name}/issues/{int(pr_number)}/comments", json=payload)
        resp.raise_for_status()
        return {"id": resp.json()["id"], "dry_run": False}


TOOLS = {
    "get_pr_files": get_pr_files,
    "get_pr_diff": get_pr_diff,
    "create_check_run": create_check_run,
    "complete_check_run": complete_check_run,
    "post_review": post_review,
    "post_comment": post_comment,
}
