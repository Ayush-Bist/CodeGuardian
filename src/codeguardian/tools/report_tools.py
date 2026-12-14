"""report-mcp: save_report, get_report, list_reports (Blob Storage or local folder)."""

from __future__ import annotations

import base64
import re
from typing import Any

from .. import runtime

FORMATS = {"html", "json", "pdf"}
SCAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _check(scan_id: str, fmt: str) -> None:
    if not SCAN_ID_RE.match(scan_id):
        raise ValueError("invalid scan_id")
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {sorted(FORMATS)}")


def save_report(scan_id: str, fmt: str, content_b64: str) -> dict[str, Any]:
    """Store a rendered report. Content is base64 so binary PDFs survive JSON transport."""
    _check(scan_id, fmt)
    location = runtime.report_store().save(scan_id, fmt, base64.b64decode(content_b64))
    return {"scan_id": scan_id, "format": fmt, "location": location}


def get_report(scan_id: str, fmt: str = "json") -> dict[str, Any]:
    _check(scan_id, fmt)
    data = runtime.report_store().load(scan_id, fmt)
    if data is None:
        raise FileNotFoundError(f"no {fmt} report for scan {scan_id}")
    return {"scan_id": scan_id, "format": fmt, "content_b64": base64.b64encode(data).decode()}


def list_reports(scan_id: str | None = None) -> dict[str, Any]:
    if scan_id is not None and not SCAN_ID_RE.match(scan_id):
        raise ValueError("invalid scan_id")
    return {"reports": runtime.report_store().list(scan_id)}


TOOLS = {"save_report": save_report, "get_report": get_report, "list_reports": list_reports}
