import json

from fastapi.testclient import TestClient

from codeguardian.orchestrator.app import create_app
from codeguardian.security import sign_github_payload


def pr_payload(repo_url: str, action="opened") -> dict:
    return {
        "action": action,
        "repository": {"full_name": "acme/shop"},
        "sender": {"login": "dev1"},
        "pull_request": {"number": 3, "head": {"ref": "main", "sha": "b" * 40, "repo": {"clone_url": repo_url}}},
    }


class FakeService:
    def __init__(self):
        self.submitted, self.ran = [], []

    def submit(self, request, scan_id=None):
        self.submitted.append(request)
        return "scan_fake"

    def run(self, scan_id, request):
        self.ran.append(scan_id)

    def status(self, scan_id):
        return {"id": scan_id, "status": "queued"} if scan_id == "scan_fake" else None


def test_webhook_rejects_bad_signature():
    client = TestClient(create_app(FakeService()))
    body = json.dumps(pr_payload("https://github.com/acme/shop.git")).encode()
    resp = client.post("/webhooks/github", content=body,
                       headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=deadbeef"})
    assert resp.status_code == 401


def test_webhook_accepts_signed_pr_event():
    fake = FakeService()
    client = TestClient(create_app(fake))
    body = json.dumps(pr_payload("https://github.com/acme/shop.git")).encode()
    resp = client.post("/webhooks/github", content=body, headers={
        "X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sign_github_payload("test-webhook-secret", body)})
    assert resp.status_code == 202 and resp.json()["scan_id"] == "scan_fake"
    req = fake.submitted[0]
    assert req.mode.value == "pr" and req.pr_number == 3 and req.repo_full_name == "acme/shop"
    assert fake.ran == ["scan_fake"]  # background task executed


def test_webhook_ignores_irrelevant_actions():
    client = TestClient(create_app(FakeService()))
    body = json.dumps(pr_payload("https://github.com/acme/shop.git", action="labeled")).encode()
    resp = client.post("/webhooks/github", content=body, headers={
        "X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sign_github_payload("test-webhook-secret", body)})
    assert resp.json()["status"] == "ignored"


def test_scan_api_requires_key_when_configured(monkeypatch):
    from codeguardian import runtime

    monkeypatch.setenv("CG_API_KEY", "k1")
    runtime.reset()
    client = TestClient(create_app(FakeService()))
    assert client.post("/scans", json={"repo_url": "https://github.com/acme/shop.git"}).status_code == 401
    ok = client.post("/scans", json={"repo_url": "https://github.com/acme/shop.git"}, headers={"X-API-Key": "k1"})
    assert ok.status_code == 202


def test_end_to_end_full_scan_and_report_download(seeded_copy):
    client = TestClient(create_app())
    resp = client.post("/scans", json={"repo_url": str(seeded_copy)})
    scan_id = resp.json()["scan_id"]
    status = client.get(f"/scans/{scan_id}").json()  # background task ran inside TestClient
    assert status["status"] == "completed"
    html = client.get(f"/scans/{scan_id}/report?format=html")
    assert html.status_code == 200 and "CodeGuardian AI" in html.text
    assert "default-src 'none'" in html.headers["content-security-policy"]
    assert client.get(f"/scans/{scan_id}/report?format=pdf").content.startswith(b"%PDF")
    assert client.get("/agents").json()["pr_gate"]["name"] == "pr-gate-agent"
