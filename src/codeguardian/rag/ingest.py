"""Knowledge ingestion: sources -> chunks + metadata -> embeddings -> hybrid index."""

from __future__ import annotations

import logging

from ..config import get_settings
from ..llm import LLMClient
from .chunker import load_chunks
from .embeddings import AzureEmbedder
from .index import AzureSearchIndex, LocalHybridIndex

log = logging.getLogger(__name__)


def ingest() -> dict:
    settings = get_settings()
    chunks = load_chunks(settings.knowledge_dir)
    if settings.azure_search_endpoint and settings.llm_enabled:
        llm = LLMClient(settings)
        embedder = AzureEmbedder(llm)
        dims = len(embedder.embed(["dimension probe"])[0])
        index = AzureSearchIndex(settings, settings.azure_search_index, embedder)
        index.ensure_index(dims)
        AzureSearchIndex(settings, settings.azure_search_memory_index, embedder).ensure_index(dims)
        index.upsert(chunks)
        target = f"azure-search:{settings.azure_search_index}"
    else:
        LocalHybridIndex(chunks)  # local index is rebuilt at startup; this validates the sources
        target = "local (in-memory, rebuilt on start)"
    log.info("ingested %d chunks into %s", len(chunks), target)
    return {"chunks": len(chunks), "target": target, "sources": sorted({c.source for c in chunks})}
