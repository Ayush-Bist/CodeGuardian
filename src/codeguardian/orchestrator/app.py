"""Orchestrator Agent - FastAPI entry point (the only externally reachable service).

* POST /webhooks/github          signed (HMAC) GitHub PR webhook  -> PR security gate
* POST /scans                     scan request API (repo URL + branch) -> full repository scan
* GET  /scans/{id}                status, decision, summary, timeline
* GET  /scans/{id}/report         HTML / PDF / JSON report
* POST /scans/{id}/override       human-in-the-loop reviewer override (resumes the graph)
* GET  /agents                    A2A agent cards
"""

from __future__ import annotations

import base64
import hmac
import json
import logging

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel

from .. import runtime
from ..a2a.client import AGENT_MODULES
from ..config import get_settings
from ..schema import Override, ScanMode, ScanRequest
from ..security import configure_logging, verify_github_signature
from ..telemetry import setup_telemetry
from .service import ScanService

log = logging.getLogger(__name__)
PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
MEDIA = {"html": "text/html; charset=utf-8", "json": "application/json", "pdf": "application/pdf"}


class FullScanRequest(BaseModel):
    repo_url: str
    branch: str = "main"
    requested_by: str = "api"


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = get_settings().api_key
    if expected and not hmac.compare_digest(x_api_key or "", expected):
        raise HTTPException(status_code=401, detail="invalid API key")


def create_app(service: ScanService | None = None) -> FastAPI:
    settings = get_settings()
    configure_logging()
    setup_telemetry("orchestrator", settings.appinsights_connection_string)
    app = FastAPI(title="CodeGuardian AI - Orchestrator", version="0.1.0")
    app.state.service = service or ScanService()

    def svc() -> ScanService:
        return app.state.service

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "llm": settings.llm_provider or False,
                "remote_agents": sorted(settings.agent_urls), "remote_mcp": sorted(settings.mcp_urls)}

    @app.post("/webhooks/github", status_code=202)
    async def github_webhook(request: Request, background: BackgroundTasks,
                             x_github_event: str = Header(default=""),
                             x_hub_signature_256: str | None = Header(default=None)) -> dict:
        body = await request.body()
        if not verify_github_signature(get_settings().github_webhook_secret, body, x_hub_signature_256):
            raise HTTPException(status_code=401, detail="invalid webhook signature")
        if x_github_event == "ping":
            return {"status": "pong"}
        if x_github_event != "pull_request":
            return {"status": "ignored", "event": x_github_event}
        payload = json.loads(body)
        if payload.get("action") not in PR_ACTIONS:
            return {"status": "ignored", "action": payload.get("action")}
        pr = payload["pull_request"]
        scan_request = ScanRequest(
            repo_url=pr["head"]["repo"]["clone_url"], branch=pr["head"]["ref"], mode=ScanMode.PR,
            repo_full_name=payload["repository"]["full_name"], pr_number=pr["number"], head_sha=pr["head"]["sha"],
            requested_by=f"github:{payload.get('sender', {}).get('login', 'unknown')}",
        )
        scan_id = svc().submit(scan_request)
        background.add_task(svc().run, scan_id, scan_request)
        return {"status": "accepted", "scan_id": scan_id}

    @app.post("/scans", status_code=202, dependencies=[Depends(require_api_key)])
    def create_scan(body: FullScanRequest, background: BackgroundTasks) -> dict:
        scan_request = ScanRequest(repo_url=body.repo_url, branch=body.branch, mode=ScanMode.FULL,
                                   requested_by=body.requested_by)
        scan_id = svc().submit(scan_request)
        background.add_task(svc().run, scan_id, scan_request)
        return {"status": "accepted", "scan_id": scan_id, "status_url": f"/scans/{scan_id}"}

    @app.get("/scans/{scan_id}", dependencies=[Depends(require_api_key)])
    def get_scan(scan_id: str) -> dict:
        doc = svc().status(scan_id)
        if doc is None:
            raise HTTPException(status_code=404, detail="scan not found")
        return doc

    @app.get("/scans/{scan_id}/report", dependencies=[Depends(require_api_key)])
    def get_report(scan_id: str, format: str = Query(default="html", pattern="^(html|json|pdf)$")) -> Response:
        try:
            data = runtime.tool_client().call("report", "get_report", scan_id=scan_id, fmt=format)
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
                   "X-Content-Type-Options": "nosniff"}
        return Response(base64.b64decode(data["content_b64"]), media_type=MEDIA[format], headers=headers)

    @app.post("/scans/{scan_id}/override", dependencies=[Depends(require_api_key)])
    def override(scan_id: str, body: Override) -> dict:
        try:
            return svc().override(scan_id, body)
        except LookupError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/scans/{scan_id}/audit", dependencies=[Depends(require_api_key)])
    def audit(scan_id: str) -> list[dict]:
        return runtime.audit_log().for_scan(scan_id)

    @app.get("/agents")
    def agents() -> dict:
        client = runtime.a2a_client()
        cards = {}
        for name in AGENT_MODULES:
            try:
                cards[name] = client.card(name).model_dump()
            except Exception as exc:
                cards[name] = {"error": str(exc)}
        return cards

    return app
