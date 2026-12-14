"""Evaluation against the seeded repository: precision / recall vs ground_truth.csv.

A finding matches a ground-truth defect when the file is the same, the CWE is the same and the line
is within +-2. Targets: recall >= 80 %, false-positive rate <= 20 %."""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import PROJECT_ROOT

LINE_TOLERANCE = 2
RECALL_TARGET = 0.80
FP_TARGET = 0.20


@dataclass
class EvalResult:
    total_defects: int
    total_findings: int
    true_positives: int
    recall: float
    precision: float
    false_positive_rate: float
    missed: list[dict[str, Any]] = field(default_factory=list)
    false_positives: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.recall >= RECALL_TARGET and self.false_positive_rate <= FP_TARGET

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "passed": self.passed, "targets": {"recall": RECALL_TARGET, "fp_rate": FP_TARGET}}


def load_ground_truth(path: Path) -> list[dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as fh:
        return [{**row, "line": int(row["line"])} for row in csv.DictReader(fh)]


def score(findings: list[dict[str, Any]], truth: list[dict[str, Any]]) -> EvalResult:
    matched_truth: set[int] = set()
    matched_findings: set[int] = set()
    for fi, f in enumerate(findings):
        ev = f["evidence"]
        for ti, t in enumerate(truth):
            if ti in matched_truth:
                continue
            if (ev["file_path"] == t["file"] and (f.get("cwe") or "") == t["cwe"]
                    and abs(ev["line_start"] - t["line"]) <= LINE_TOLERANCE):
                matched_truth.add(ti)
                matched_findings.add(fi)
                break
    tp = len(matched_truth)
    n_find = len(findings)
    fp = [f for i, f in enumerate(findings) if i not in matched_findings]
    return EvalResult(
        total_defects=len(truth), total_findings=n_find, true_positives=tp,
        recall=tp / len(truth) if truth else 1.0,
        precision=len(matched_findings) / n_find if n_find else 1.0,
        false_positive_rate=len(fp) / n_find if n_find else 0.0,
        missed=[t for i, t in enumerate(truth) if i not in matched_truth],
        false_positives=[{"file": f["evidence"]["file_path"], "line": f["evidence"]["line_start"],
                          "cwe": f.get("cwe"), "title": f["title"]} for f in fp],
    )


def evaluate(repo: Path | None = None, truth_csv: Path | None = None) -> EvalResult:
    from .orchestrator.service import ScanService
    from .schema import ScanMode, ScanRequest

    repo = repo or PROJECT_ROOT / "seeded_repo"
    truth_csv = truth_csv or PROJECT_ROOT / "evaluation" / "ground_truth.csv"
    service = ScanService()
    request = ScanRequest(repo_url=str(repo), branch="main", mode=ScanMode.FULL, requested_by="evaluator")
    scan_id = service.submit(request)
    service.run(scan_id, request)
    report = service.state(scan_id).get("report")
    if not report:
        raise RuntimeError(f"evaluation scan produced no report: {service.status(scan_id)}")
    return score(report["findings"], load_ground_truth(truth_csv))
