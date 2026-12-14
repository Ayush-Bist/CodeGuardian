"""Knowledge sources -> chunks with metadata (section / rule-level chunking).

Supported sources in the knowledge directory:
* ``*.json`` - a list of entries (OWASP categories, CWE guidance) - one chunk per entry.
* ``*.md``   - split on ``## `` headings; an optional ``<!-- meta: cwe=CWE-89 owasp=A03:2021
  language=python mandatory=true -->`` line under a heading sets that section's metadata.
* ``cwe_catalog.json`` - id -> name map, used for CWE validation (not chunked).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path

META_RE = re.compile(r"<!--\s*meta:(.*?)-->", re.S)


@dataclass
class Chunk:
    id: str
    content: str
    title: str
    source: str
    topic: str = "general"
    language: str = "any"
    cwe_id: str | None = None
    owasp_id: str | None = None
    mandatory: bool = False
    url: str | None = None
    fix: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _json_chunks(path: Path) -> list[Chunk]:
    entries = json.loads(path.read_text(encoding="utf-8"))
    chunks = []
    for i, e in enumerate(entries):
        body = e["content"]
        if e.get("fix"):
            body += f"\n\nRecommended fix: {e['fix']}"
        chunks.append(
            Chunk(
                id=e.get("id") or f"{_slug(path.stem)}-{i}",
                content=body,
                title=e["title"],
                source=e.get("source", path.stem),
                topic=e.get("topic", path.stem),
                language=e.get("language", "any"),
                cwe_id=e.get("cwe_id"),
                owasp_id=e.get("owasp_id"),
                mandatory=bool(e.get("mandatory", False)),
                url=e.get("url"),
                fix=e.get("fix"),
            )
        )
    return chunks


def _markdown_chunks(path: Path) -> list[Chunk]:
    text = path.read_text(encoding="utf-8")
    doc_title = text.splitlines()[0].lstrip("# ").strip() if text.startswith("#") else path.stem
    sections = re.split(r"^## +", text, flags=re.M)[1:]
    chunks = []
    for i, section in enumerate(sections):
        heading, _, body = section.partition("\n")
        meta: dict[str, str] = {}
        m = META_RE.search(body)
        if m:
            for pair in m.group(1).split():
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    meta[k.strip()] = v.strip()
            body = META_RE.sub("", body)
        fix = None
        fix_match = re.search(r"(?im)^\*\*fix:\*\*\s*(.+)$", body)
        if fix_match:
            fix = fix_match.group(1).strip()
        chunks.append(
            Chunk(
                id=f"{_slug(path.stem)}-{i}",
                content=f"{heading.strip()}\n{body.strip()}",
                title=f"{doc_title}: {heading.strip()}",
                source=doc_title,
                topic=meta.get("topic", _slug(path.stem)),
                language=meta.get("language", "any"),
                cwe_id=meta.get("cwe"),
                owasp_id=meta.get("owasp"),
                mandatory=meta.get("mandatory", "false").lower() == "true",
                fix=fix,
            )
        )
    return chunks


def load_chunks(knowledge_dir: Path) -> list[Chunk]:
    chunks: list[Chunk] = []
    for path in sorted(knowledge_dir.glob("*")):
        if path.name == "cwe_catalog.json":
            continue
        if path.suffix == ".json":
            chunks.extend(_json_chunks(path))
        elif path.suffix == ".md":
            chunks.extend(_markdown_chunks(path))
    return chunks


@lru_cache(maxsize=4)
def cwe_catalog(knowledge_dir: Path) -> dict[str, str]:
    path = knowledge_dir / "cwe_catalog.json"
    catalog = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    for chunk in load_chunks(knowledge_dir):
        if chunk.cwe_id and chunk.cwe_id not in catalog:
            catalog[chunk.cwe_id] = chunk.title
    return catalog


@lru_cache(maxsize=4)
def owasp_ids(knowledge_dir: Path) -> frozenset[str]:
    return frozenset(c.owasp_id for c in load_chunks(knowledge_dir) if c.owasp_id)
