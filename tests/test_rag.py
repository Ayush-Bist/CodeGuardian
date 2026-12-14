from codeguardian import runtime
from codeguardian.config import get_settings
from codeguardian.rag.chunker import cwe_catalog, load_chunks


def test_chunks_have_metadata():
    chunks = load_chunks(get_settings().knowledge_dir)
    assert len(chunks) > 30
    assert any(c.mandatory for c in chunks)
    assert all(c.id and c.content and c.source for c in chunks)


def test_hybrid_search_finds_relevant_guidance():
    hits = runtime.knowledge_index().search("SQL query built with f-string from request", top_k=3)
    assert any(h.chunk.cwe_id == "CWE-89" for h in hits)


def test_cwe_filter():
    hits = runtime.knowledge_index().search("unsafe loading", top_k=3, cwe_id="CWE-502")
    assert hits and all(h.chunk.cwe_id == "CWE-502" for h in hits)


def test_cwe_catalog():
    catalog = cwe_catalog(get_settings().knowledge_dir)
    assert "CWE-89" in catalog and "CWE-1427" in catalog
