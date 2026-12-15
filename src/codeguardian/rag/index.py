"""Hybrid (keyword + vector) retrieval: Azure AI Search, or a local BM25 + cosine index fused with RRF.

Index fields: id, content, content_vector, title, source, topic, language, cwe_id, owasp_id, mandatory.
"""

from __future__ import annotations

import json
import logging
import math
import threading
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ..config import Settings
from .chunker import Chunk, load_chunks
from .embeddings import AzureEmbedder, HashingEmbedder, cosine, tokenize

log = logging.getLogger(__name__)
RRF_K = 60


@dataclass
class Hit:
    chunk: Chunk
    score: float


class LocalHybridIndex:
    def __init__(self, chunks: list[Chunk] | None = None, embedder=None):
        self.embedder = embedder or HashingEmbedder()
        self.chunks: list[Chunk] = []
        self.vectors: list[list[float]] = []
        self._tf: list[Counter] = []
        self._df: Counter = Counter()
        self._avg_len = 1.0
        self._lock = threading.Lock()
        if chunks:
            self.upsert(chunks)

    def upsert(self, chunks: list[Chunk]) -> None:
        with self._lock:
            existing = {c.id: i for i, c in enumerate(self.chunks)}
            vectors = self.embedder.embed([f"{c.title}\n{c.content}" for c in chunks])
            for chunk, vec in zip(chunks, vectors, strict=True):
                tf = Counter(tokenize(f"{chunk.title} {chunk.content} {chunk.cwe_id or ''}"))
                if chunk.id in existing:
                    i = existing[chunk.id]
                    self.chunks[i], self.vectors[i], self._tf[i] = chunk, vec, tf
                else:
                    self.chunks.append(chunk)
                    self.vectors.append(vec)
                    self._tf.append(tf)
            self._df = Counter()
            for tf in self._tf:
                self._df.update(tf.keys())
            self._avg_len = sum(sum(tf.values()) for tf in self._tf) / max(len(self._tf), 1)

    def _bm25(self, query_tokens: list[str], i: int, k1: float = 1.5, b: float = 0.75) -> float:
        tf = self._tf[i]
        length = sum(tf.values())
        n = len(self.chunks)
        score = 0.0
        for tok in query_tokens:
            if tok not in tf:
                continue
            idf = math.log(1 + (n - self._df[tok] + 0.5) / (self._df[tok] + 0.5))
            freq = tf[tok]
            score += idf * freq * (k1 + 1) / (freq + k1 * (1 - b + b * length / self._avg_len))
        return score

    def search(self, query: str, top_k: int = 5, cwe_id: str | None = None, language: str | None = None) -> list[Hit]:
        with self._lock:
            candidates = list(range(len(self.chunks)))
            if cwe_id:
                filtered = [i for i in candidates if self.chunks[i].cwe_id == cwe_id]
                candidates = filtered or candidates
            if language:
                filtered = [i for i in candidates if self.chunks[i].language in (language, "any")]
                candidates = filtered or candidates
            if not candidates:
                return []
            q_tokens = tokenize(query)
            q_vec = self.embedder.embed([query])[0]
            keyword = sorted(candidates, key=lambda i: self._bm25(q_tokens, i), reverse=True)
            vector = sorted(candidates, key=lambda i: cosine(q_vec, self.vectors[i]), reverse=True)
            fused: dict[int, float] = {}
            for ranking in (keyword, vector):
                for rank, i in enumerate(ranking):
                    fused[i] = fused.get(i, 0.0) + 1.0 / (RRF_K + rank + 1)
            best = sorted(fused, key=fused.get, reverse=True)[:top_k]
            return [Hit(self.chunks[i], fused[i]) for i in best]

    # persistence (semantic memory)
    def save(self, path: Path) -> None:
        with self._lock:
            path.write_text(json.dumps([c.to_dict() for c in self.chunks]), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "LocalHybridIndex":
        if not path.exists():
            return cls()
        return cls([Chunk(**d) for d in json.loads(path.read_text(encoding="utf-8"))])


class AzureSearchIndex:
    def __init__(self, settings: Settings, index_name: str, embedder):
        from azure.core.credentials import AzureKeyCredential
        from azure.search.documents import SearchClient

        if settings.azure_search_api_key:
            credential = AzureKeyCredential(settings.azure_search_api_key)
        else:
            from azure.identity import DefaultAzureCredential

            credential = (
                DefaultAzureCredential(managed_identity_client_id=settings.azure_client_id)
                if settings.azure_client_id
                else DefaultAzureCredential()
            )
        self.settings = settings
        self.index_name = index_name
        self.credential = credential
        self.embedder = embedder
        self.client = SearchClient(settings.azure_search_endpoint, index_name, credential)

    def ensure_index(self, dimensions: int) -> None:
        from azure.search.documents.indexes import SearchIndexClient
        from azure.search.documents.indexes.models import (
            HnswAlgorithmConfiguration,
            SearchableField,
            SearchField,
            SearchFieldDataType,
            SearchIndex,
            SimpleField,
            VectorSearch,
            VectorSearchProfile,
        )

        fields = [
            SimpleField(name="id", type=SearchFieldDataType.String, key=True),
            SearchableField(name="content", type=SearchFieldDataType.String),
            SearchableField(name="title", type=SearchFieldDataType.String),
            SearchField(
                name="content_vector",
                type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                searchable=True,
                vector_search_dimensions=dimensions,
                vector_search_profile_name="hnsw-profile",
            ),
            SimpleField(name="source", type=SearchFieldDataType.String, filterable=True),
            SimpleField(name="topic", type=SearchFieldDataType.String, filterable=True),
            SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
            SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
            SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
            SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
            SimpleField(name="url", type=SearchFieldDataType.String),
            SimpleField(name="fix", type=SearchFieldDataType.String),
        ]
        vector_search = VectorSearch(
            algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
            profiles=[VectorSearchProfile(name="hnsw-profile", algorithm_configuration_name="hnsw")],
        )
        SearchIndexClient(self.settings.azure_search_endpoint, self.credential).create_or_update_index(
            SearchIndex(name=self.index_name, fields=fields, vector_search=vector_search)
        )

    def upsert(self, chunks: list[Chunk]) -> None:
        vectors = self.embedder.embed([f"{c.title}\n{c.content}" for c in chunks])
        docs = [{**c.to_dict(), "content_vector": v} for c, v in zip(chunks, vectors, strict=True)]
        for i in range(0, len(docs), 100):
            self.client.upload_documents(docs[i : i + 100])

    def search(self, query: str, top_k: int = 5, cwe_id: str | None = None, language: str | None = None) -> list[Hit]:
        from azure.search.documents.models import VectorizedQuery

        vector = self.embedder.embed([query])[0]
        filters = []
        if cwe_id and cwe_id.replace("-", "").isalnum():
            filters.append(f"cwe_id eq '{cwe_id}'")
        if language and language.isalnum():
            filters.append(f"(language eq '{language}' or language eq 'any')")
        results = list(
            self.client.search(
                search_text=query,
                vector_queries=[VectorizedQuery(vector=vector, k_nearest_neighbors=top_k, fields="content_vector")],
                filter=" and ".join(filters) or None,
                top=top_k,
            )
        )
        if not results and filters:
            return self.search(query, top_k)
        fields = Chunk.__dataclass_fields__
        return [
            Hit(Chunk(**{k: r.get(k) for k in fields if k in r}), r.get("@search.score", 0.0)) for r in results
        ]


def _azure_ready(settings: Settings) -> bool:
    return bool(settings.azure_search_endpoint and settings.embeddings_enabled)


def build_knowledge_index(settings: Settings):
    if _azure_ready(settings):
        from ..llm import LLMClient

        return AzureSearchIndex(settings, settings.azure_search_index, AzureEmbedder(LLMClient(settings)))
    index = LocalHybridIndex(load_chunks(settings.knowledge_dir))
    log.info("local knowledge index built with %d chunks", len(index.chunks))
    return index


class SemanticMemory:
    """Embeddings of confirmed findings and their fixes - 'have we seen and fixed this before?'"""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._path = settings.data_dir / "semantic_memory.json"
        if _azure_ready(settings):
            from ..llm import LLMClient

            self.index = AzureSearchIndex(settings, settings.azure_search_memory_index, AzureEmbedder(LLMClient(settings)))
            self._local = False
        else:
            self.index = LocalHybridIndex.load(self._path)
            self._local = True

    def remember(self, repo: str, findings: list) -> None:
        chunks = [
            Chunk(
                id=f"mem-{f.fingerprint}",
                content=f"{f.title} in {f.evidence.file_path}: {f.evidence.snippet}\nFix applied: {f.fix}",
                title=f.title,
                source=f"memory:{repo}",
                topic="past-fix",
                cwe_id=f.cwe,
                owasp_id=f.owasp,
                fix=f.fix,
            )
            for f in findings
        ]
        if not chunks:
            return
        self.index.upsert(chunks)
        if self._local:
            self.index.save(self._path)

    def recall(self, query: str, top_k: int = 3, cwe_id: str | None = None) -> list[Hit]:
        if self._local and not self.index.chunks:
            return []
        return self.index.search(query, top_k=top_k, cwe_id=cwe_id)
