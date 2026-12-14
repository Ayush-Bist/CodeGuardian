"""Shared Finding Schema - the typed contract every agent, tool and store speaks."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from .security import mask_secrets


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "major": 3, "minor": 2, "info": 1}[self.value]


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    SECRET = "secret"
    DEPENDENCY = "dependency"
    BUG = "bug"
    ERROR = "error"
    CODE_SMELL = "code_smell"


class FindingStatus(str, Enum):
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class ScanMode(str, Enum):
    FULL = "full"
    PR = "pr"


CWE_RE = re.compile(r"^CWE-\d{1,5}$")


class Evidence(BaseModel):
    file_path: str
    line_start: int = Field(ge=1)
    line_end: int | None = None
    snippet: str = ""

    @field_validator("file_path")
    @classmethod
    def _posix(cls, v: str) -> str:
        v = v.replace("\\", "/")
        while v.startswith("./"):
            v = v[2:]
        return v


class Citation(BaseModel):
    source: str
    title: str
    chunk_id: str
    url: str | None = None


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: new_id("f_"))
    rule_id: str
    title: str
    description: str = ""
    category: Category
    severity: Severity
    cwe: str | None = None
    owasp: str | None = None
    evidence: Evidence
    fix: str = ""
    tool: str = "builtin"
    tools: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    status: FindingStatus = FindingStatus.CANDIDATE
    validation_note: str = ""
    explanation: str = ""
    citations: list[Citation] = Field(default_factory=list)
    pre_existing: bool = False

    @field_validator("cwe")
    @classmethod
    def _normalise_cwe(cls, v: str | None) -> str | None:
        if v is None or str(v).strip() == "":
            return None
        v = str(v).strip().upper()
        if v.isdigit():
            v = f"CWE-{v}"
        return v

    @property
    def dedupe_key(self) -> str:
        """Same issue reported by several tools at the same place collapses to one finding."""
        return f"{self.evidence.file_path}:{self.evidence.line_start}:{self.cwe or self.rule_id}"

    @property
    def fingerprint(self) -> str:
        """Stable across line shifts - used by feedback memory for accepted false positives."""
        snippet = re.sub(r"\s+", " ", mask_secrets(self.evidence.snippet)).strip()
        raw = f"{self.evidence.file_path}|{self.cwe or self.rule_id}|{snippet}"
        return hashlib.sha256(raw.encode()).hexdigest()[:24]


class FileInfo(BaseModel):
    path: str
    language: str
    size: int
    lines: int
    sha256: str


class ScanRequest(BaseModel):
    repo_url: str
    branch: str = "main"
    mode: ScanMode = ScanMode.FULL
    repo_full_name: str | None = None
    pr_number: int | None = None
    head_sha: str | None = None
    requested_by: str = "api"


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


class Report(BaseModel):
    scan_id: str
    repo: str
    branch: str
    mode: ScanMode
    commit: str | None = None
    created_at: str = Field(default_factory=utcnow)
    summary: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    files_scanned: int = 0
    tools_run: list[str] = Field(default_factory=list)
    rejected_count: int = 0
    build_attempt: int = 1
    artifacts: dict[str, str] = Field(default_factory=dict)


class ReportDefect(BaseModel):
    code: str
    message: str
    finding_id: str | None = None
    blocking: bool = True


class ValidationResult(BaseModel):
    valid: bool
    defects: list[ReportDefect] = Field(default_factory=list)


class GateDecision(str, Enum):
    BLOCK = "block"
    APPROVE_WITH_WARNINGS = "approve_with_warnings"
    APPROVE = "approve"
    BLOCK_FAIL_CLOSED = "block_fail_closed"
    APPROVE_OVERRIDE = "approve_override"

    @property
    def blocks(self) -> bool:
        return self in (GateDecision.BLOCK, GateDecision.BLOCK_FAIL_CLOSED)


class GateResult(BaseModel):
    decision: GateDecision
    reason: str
    counts: dict[str, int] = Field(default_factory=dict)
    check_conclusion: str  # GitHub check-run conclusion
    review_event: str      # GitHub review event
    decided_at: str = Field(default_factory=utcnow)


class Override(BaseModel):
    reviewer: str
    reason: str = Field(min_length=3)
    action: str = Field(default="approve", pattern="^(approve|uphold)$")
    false_positive_ids: list[str] = Field(default_factory=list)


def dump(model: BaseModel | list[BaseModel]) -> Any:
    if isinstance(model, list):
        return [m.model_dump(mode="json") for m in model]
    return model.model_dump(mode="json")
