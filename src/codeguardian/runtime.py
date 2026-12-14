"""Process-wide singletons (stores, indexes, clients) chosen from settings: Azure or local."""

from __future__ import annotations

from functools import lru_cache

from .config import get_settings
from .memory.store import (
    AuditLog,
    BlobReportStore,
    CosmosStore,
    FeedbackMemory,
    FindingsHistory,
    JsonFileStore,
    LocalReportStore,
)


@lru_cache(maxsize=1)
def document_store():
    s = get_settings()
    return CosmosStore(s) if s.cosmos_endpoint else JsonFileStore(s.data_dir)


@lru_cache(maxsize=1)
def report_store():
    s = get_settings()
    return BlobReportStore(s) if s.blob_account_url else LocalReportStore(s.data_dir)


def findings_history() -> FindingsHistory:
    return FindingsHistory(document_store())


def feedback_memory() -> FeedbackMemory:
    return FeedbackMemory(document_store())


def audit_log() -> AuditLog:
    return AuditLog(document_store())


@lru_cache(maxsize=1)
def knowledge_index():
    from .rag.index import build_knowledge_index

    return build_knowledge_index(get_settings())


@lru_cache(maxsize=1)
def semantic_memory():
    from .rag.index import SemanticMemory

    return SemanticMemory(get_settings())


@lru_cache(maxsize=1)
def tool_client():
    from .mcp_client import ToolClient

    return ToolClient(get_settings())


@lru_cache(maxsize=1)
def a2a_client():
    from .a2a.client import A2AClient

    return A2AClient(get_settings())


def reset() -> None:
    """Drop every cached singleton (tests, settings changes)."""
    get_settings.cache_clear()
    for fn in (document_store, report_store, knowledge_index, semantic_memory, tool_client, a2a_client):
        fn.cache_clear()
