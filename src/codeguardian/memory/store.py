"""Data & memory layer.

* Document store  - Cosmos DB in Azure, JSON files locally. Holds scans, findings history,
  feedback memory (accepted false positives), overrides and the audit log.
* Report store    - Blob Storage in Azure, local folder otherwise (HTML / PDF / JSON reports).
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any, Protocol

from ..config import Settings
from ..schema import Finding, Report, new_id, utcnow

log = logging.getLogger(__name__)

COLLECTIONS = ("scans", "findings", "feedback", "overrides", "audit")


class DocumentStore(Protocol):
    def upsert(self, collection: str, doc: dict[str, Any]) -> dict[str, Any]: ...
    def get(self, collection: str, doc_id: str) -> dict[str, Any] | None: ...
    def query(self, collection: str, **equals: Any) -> list[dict[str, Any]]: ...


class JsonFileStore:
    """Thread-safe JSON-file document store used for local runs and tests."""

    def __init__(self, root: Path):
        self.root = root / "db"
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _file(self, collection: str) -> Path:
        if collection not in COLLECTIONS:
            raise ValueError(f"unknown collection {collection}")
        return self.root / f"{collection}.json"

    def _load(self, collection: str) -> dict[str, dict[str, Any]]:
        path = self._file(collection)
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def upsert(self, collection: str, doc: dict[str, Any]) -> dict[str, Any]:
        doc = dict(doc)
        doc.setdefault("id", new_id())
        with self._lock:
            data = self._load(collection)
            data[doc["id"]] = doc
            tmp = self._file(collection).with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")
            tmp.replace(self._file(collection))
        return doc

    def get(self, collection: str, doc_id: str) -> dict[str, Any] | None:
        with self._lock:
            return self._load(collection).get(doc_id)

    def query(self, collection: str, **equals: Any) -> list[dict[str, Any]]:
        with self._lock:
            docs = list(self._load(collection).values())
        return [d for d in docs if all(d.get(k) == v for k, v in equals.items())]


class CosmosStore:
    """Cosmos DB (NoSQL API) store; containers are partitioned by /repo."""

    def __init__(self, settings: Settings):
        from azure.cosmos import CosmosClient
        from azure.identity import DefaultAzureCredential

        credential = (
            DefaultAzureCredential(managed_identity_client_id=settings.azure_client_id)
            if settings.azure_client_id
            else DefaultAzureCredential()
        )
        client = CosmosClient(settings.cosmos_endpoint, credential=credential)
        # Database and containers are provisioned by infra/deploy.sh: Entra ID data-plane roles
        # (least privilege) cannot create them, so this only opens existing resources.
        db = client.get_database_client(settings.cosmos_database)
        self._containers = {name: db.get_container_client(name) for name in COLLECTIONS}

    def upsert(self, collection: str, doc: dict[str, Any]) -> dict[str, Any]:
        doc = dict(doc)
        doc.setdefault("id", new_id())
        doc.setdefault("repo", "_global")
        self._containers[collection].upsert_item(json.loads(json.dumps(doc, default=str)))
        return doc

    def get(self, collection: str, doc_id: str) -> dict[str, Any] | None:
        items = list(
            self._containers[collection].query_items(
                "SELECT * FROM c WHERE c.id = @id",
                parameters=[{"name": "@id", "value": doc_id}],
                enable_cross_partition_query=True,
            )
        )
        return items[0] if items else None

    def query(self, collection: str, **equals: Any) -> list[dict[str, Any]]:
        clauses = " AND ".join(f"c.{k} = @{k}" for k in equals) or "true"
        params = [{"name": f"@{k}", "value": v} for k, v in equals.items()]
        return list(
            self._containers[collection].query_items(
                f"SELECT * FROM c WHERE {clauses}", parameters=params, enable_cross_partition_query=True
            )
        )


# --------------------------------------------------------------------------- domain stores


class FindingsHistory:
    def __init__(self, store: DocumentStore):
        self.store = store

    def save_scan(self, report: Report) -> None:
        self.store.upsert(
            "findings",
            {
                "id": report.scan_id,
                "repo": report.repo,
                "branch": report.branch,
                "mode": report.mode.value,
                "commit": report.commit,
                "created_at": report.created_at,
                "summary": report.summary,
                "findings": [f.model_dump(mode="json") for f in report.findings],
            },
        )

    def for_repo(self, repo: str) -> list[dict[str, Any]]:
        return sorted(self.store.query("findings", repo=repo), key=lambda d: d.get("created_at", ""))


class FeedbackMemory:
    """Accepted false positives. Code Validation consults this so a dismissed finding stays dismissed."""

    def __init__(self, store: DocumentStore):
        self.store = store

    def add_false_positive(self, repo: str, finding: Finding, reviewer: str, reason: str) -> None:
        self.store.upsert(
            "feedback",
            {
                "id": f"{repo}:{finding.fingerprint}".replace("/", "_"),
                "repo": repo,
                "fingerprint": finding.fingerprint,
                "rule_id": finding.rule_id,
                "file_path": finding.evidence.file_path,
                "reviewer": reviewer,
                "reason": reason,
                "created_at": utcnow(),
            },
        )

    def false_positive_fingerprints(self, repo: str) -> set[str]:
        return {d["fingerprint"] for d in self.store.query("feedback", repo=repo)}


class AuditLog:
    def __init__(self, store: DocumentStore):
        self.store = store

    def record(self, event: str, scan_id: str, repo: str, actor: str = "codeguardian", **details: Any) -> None:
        self.store.upsert(
            "audit",
            {"id": new_id("a_"), "event": event, "scan_id": scan_id, "repo": repo, "actor": actor,
             "at": utcnow(), "details": details},
        )

    def for_scan(self, scan_id: str) -> list[dict[str, Any]]:
        return sorted(self.store.query("audit", scan_id=scan_id), key=lambda d: d["at"])


# --------------------------------------------------------------------------- report blobs

CONTENT_TYPES = {"html": "text/html", "json": "application/json", "pdf": "application/pdf"}


class LocalReportStore:
    def __init__(self, root: Path):
        self.root = root / "reports"
        self.root.mkdir(parents=True, exist_ok=True)

    def save(self, scan_id: str, fmt: str, data: bytes) -> str:
        folder = self.root / scan_id
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"report.{fmt}"
        path.write_bytes(data)
        return str(path)

    def load(self, scan_id: str, fmt: str) -> bytes | None:
        path = self.root / scan_id / f"report.{fmt}"
        return path.read_bytes() if path.exists() else None

    def list(self, scan_id: str | None = None) -> list[str]:
        base = self.root / scan_id if scan_id else self.root
        return sorted(str(p.relative_to(self.root)).replace("\\", "/") for p in base.rglob("report.*")) if base.exists() else []


class BlobReportStore:
    def __init__(self, settings: Settings):
        from azure.identity import DefaultAzureCredential
        from azure.storage.blob import BlobServiceClient

        credential = (
            DefaultAzureCredential(managed_identity_client_id=settings.azure_client_id)
            if settings.azure_client_id
            else DefaultAzureCredential()
        )
        service = BlobServiceClient(settings.blob_account_url, credential=credential)
        self.container = service.get_container_client(settings.blob_container)
        try:
            self.container.create_container()
        except Exception:  # already exists / no create permission
            pass

    def save(self, scan_id: str, fmt: str, data: bytes) -> str:
        from azure.storage.blob import ContentSettings

        name = f"{scan_id}/report.{fmt}"
        self.container.upload_blob(
            name, data, overwrite=True, content_settings=ContentSettings(content_type=CONTENT_TYPES.get(fmt))
        )
        return f"{self.container.url}/{name}"

    def load(self, scan_id: str, fmt: str) -> bytes | None:
        try:
            return self.container.download_blob(f"{scan_id}/report.{fmt}").readall()
        except Exception:
            return None

    def list(self, scan_id: str | None = None) -> list[str]:
        prefix = f"{scan_id}/" if scan_id else None
        return [b.name for b in self.container.list_blobs(name_starts_with=prefix)]
