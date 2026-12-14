"""ScanService - runs the LangGraph workflow with a durable checkpointer and tracks scan status."""

from __future__ import annotations

import logging
import sqlite3
import threading
from typing import Any

from langgraph.types import Command

from .. import runtime
from ..config import get_settings
from ..schema import Override, ScanRequest, new_id, utcnow
from .graph import build_graph

log = logging.getLogger(__name__)


def _checkpointer():
    settings = get_settings()
    try:
        from langgraph.checkpoint.sqlite import SqliteSaver

        conn = sqlite3.connect(str(settings.checkpoint_db), check_same_thread=False)
        return SqliteSaver(conn)
    except ImportError:  # pragma: no cover
        from langgraph.checkpoint.memory import MemorySaver

        log.warning("langgraph-checkpoint-sqlite missing; using in-memory checkpoints")
        return MemorySaver()


class ScanService:
    def __init__(self):
        self.graph = build_graph(_checkpointer())
        self._locks: dict[str, threading.Lock] = {}

    # ------------------------------------------------------------------ lifecycle

    def submit(self, request: ScanRequest, scan_id: str | None = None) -> str:
        scan_id = scan_id or new_id("scan_")
        runtime.document_store().upsert("scans", {
            "id": scan_id, "repo": request.repo_full_name or request.repo_url, "mode": request.mode.value,
            "branch": request.branch, "pr_number": request.pr_number, "head_sha": request.head_sha,
            "status": "queued", "created_at": utcnow(), "updated_at": utcnow(), "requested_by": request.requested_by,
        })
        runtime.audit_log().record("scan_requested", scan_id, request.repo_full_name or request.repo_url,
                                   actor=request.requested_by, mode=request.mode.value)
        return scan_id

    def run(self, scan_id: str, request: ScanRequest | dict[str, Any]) -> dict[str, Any]:
        request_dict = request.model_dump(mode="json") if isinstance(request, ScanRequest) else dict(request)
        self._update(scan_id, status="running")
        config = {"configurable": {"thread_id": scan_id}}
        initial = {"scan_id": scan_id, "mode": request_dict["mode"], "request": request_dict, "status": "running",
                   "events": []}
        try:
            self.graph.invoke(initial, config)
        except Exception as exc:  # the graph converts node errors itself; this is a last resort
            log.exception("scan %s crashed", scan_id)
            self._update(scan_id, status="failed", error=f"{type(exc).__name__}: {exc}"[:500])
        finally:
            self._cleanup(scan_id)
        return self._sync_status(scan_id)

    def override(self, scan_id: str, override: Override) -> dict[str, Any]:
        lock = self._locks.setdefault(scan_id, threading.Lock())
        with lock:
            config = {"configurable": {"thread_id": scan_id}}
            snapshot = self.graph.get_state(config)
            if "human_review" not in (snapshot.next or ()):
                raise LookupError("scan is not awaiting human review")
            self.graph.invoke(Command(resume=override.model_dump()), config)
            return self._sync_status(scan_id)

    # ------------------------------------------------------------------ status

    def state(self, scan_id: str) -> dict[str, Any]:
        snapshot = self.graph.get_state({"configurable": {"thread_id": scan_id}})
        return dict(snapshot.values or {})

    def status(self, scan_id: str) -> dict[str, Any] | None:
        return runtime.document_store().get("scans", scan_id)

    def _sync_status(self, scan_id: str) -> dict[str, Any]:
        snapshot = self.graph.get_state({"configurable": {"thread_id": scan_id}})
        values = snapshot.values or {}
        status = values.get("status", "unknown")
        if "human_review" in (snapshot.next or ()):
            status = "awaiting_review"
        report = values.get("report") or {}
        return self._update(
            scan_id, status=status, error=values.get("error"), decision=values.get("decision"),
            summary=report.get("summary"), findings=len(report.get("findings", [])) if report else None,
            artifacts=values.get("artifacts"), override=values.get("override"),
            timeline=values.get("events", []),
        )

    def _update(self, scan_id: str, **fields: Any) -> dict[str, Any]:
        store = runtime.document_store()
        doc = store.get("scans", scan_id) or {"id": scan_id}
        doc.update({k: v for k, v in fields.items() if v is not None or k == "error"})
        doc["updated_at"] = utcnow()
        return store.upsert("scans", doc)

    def _cleanup(self, scan_id: str) -> None:
        try:
            runtime.tool_client().call("repo", "cleanup_workspace", scan_id=scan_id)
        except Exception:
            log.warning("workspace cleanup failed for %s", scan_id)
