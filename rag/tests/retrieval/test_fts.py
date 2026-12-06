"""FTS 检索器：中文命中、过滤与索引校验。"""

from __future__ import annotations

from pathlib import Path

import pytest

from retrieval.dense import IndexMismatchError
from retrieval.fts import FtsRetriever
from support import build_tiny_index


def test_fts_search_hits_chinese_content(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    retriever = FtsRetriever(index_dir, manifest_path)

    hits = retriever.search("格式化字符串", limit=10)

    assert hits
    assert any("格式化字符串" in hit.content for hit in hits)
    assert all(hit.score > 0 for hit in hits)


def test_fts_search_applies_source_filter(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    retriever = FtsRetriever(index_dir, manifest_path)

    hits = retriever.search("alg", limit=10, filters={"source_type": "knowledge"})

    assert hits
    assert all(hit.source_type == "knowledge" for hit in hits)


def test_fts_requires_manifest_fts(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path, create_fts=False)

    with pytest.raises(IndexMismatchError, match="FTS"):
        FtsRetriever(index_dir, manifest_path)


def test_fts_rejects_missing_index_name(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)

    with pytest.raises(IndexMismatchError, match="索引名"):
        FtsRetriever(index_dir, manifest_path, index_name="missing")


def test_fts_rejects_empty_query(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    retriever = FtsRetriever(index_dir, manifest_path)

    with pytest.raises(ValueError, match="query"):
        retriever.search("   ")
