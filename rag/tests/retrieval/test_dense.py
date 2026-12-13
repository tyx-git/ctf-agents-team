"""DenseRetriever 的集成测试：临时索引 + stub provider。"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from chunking.common import build_chunk
from indexing.build import build_index
from indexing.manifest import write_manifest, build_manifest
from retrieval.dense import DenseRetriever, IndexMismatchError, build_where
from support import StubEmbeddingProvider


def test_build_where_rejects_unknown_fields() -> None:
    assert build_where({"source_type": "exp"}) == "source_type = 'exp'"
    with pytest.raises(ValueError, match="不支持的 filter"):
        build_where({"name": "x"})
    with pytest.raises(ValueError, match="非空"):
        build_where({"kind": ""})


def test_build_where_escapes_quotes() -> None:
    assert build_where({"kind": "O'Brien"}) == "kind = 'O''Brien'"


def _chunk(text: str, chunk_id: str, kind: str = "section") -> object:
    return build_chunk(
        chunk_id=chunk_id,
        record_id="knowledge:demo",
        source_type="knowledge",
        source_path="knowledge/demo.md",
        source_line=1,
        challenge="web",
        name="Demo",
        technique="",
        status="",
        categories=["web"],
        tags=[],
        kind=kind,
        evidence_role="reference",
        item_index=-1,
        part_index=0,
        content=text,
        context_header="",
        record_hash="a" * 64,
    )


def _make_index(tmp_path: Path) -> tuple[Path, Path]:
    provider = StubEmbeddingProvider(dim=16)
    chunks = [
        _chunk("ret2libc leak libc", "knowledge:demo:section-a"),
        _chunk("docker escape", "knowledge:demo:section-b"),
    ]
    index_dir = tmp_path / "lancedb"
    from stores.lance import LanceChunkStore
    from indexing.schema import chunk_schema, chunk_to_row

    store = LanceChunkStore(index_dir)
    rows = [
        chunk_to_row(chunk, provider.encode([chunk.context_header + "\n" + chunk.content])[0])
        for chunk in chunks
    ]
    store.write_table("chunks", rows, chunk_schema(provider.dim))
    manifest_path = tmp_path / "index_manifest.json"
    write_manifest(
        manifest_path,
        build_manifest(chunks, provider=provider, table="chunks"),
    )
    return index_dir, manifest_path


def test_retriever_returns_scored_chunks(tmp_path: Path) -> None:
    index_dir, manifest_path = _make_index(tmp_path)
    retriever = DenseRetriever(index_dir, manifest_path, StubEmbeddingProvider(dim=16))

    results = retriever.search("ret2libc", limit=5)

    assert results
    assert results[0].chunk_id == "knowledge:demo:section-a"
    assert results[0].score >= results[-1].score
    assert results[0].source_path == "knowledge/demo.md"


def test_retriever_scores_are_cosine(tmp_path: Path) -> None:
    index_dir, manifest_path = _make_index(tmp_path)
    retriever = DenseRetriever(index_dir, manifest_path, StubEmbeddingProvider(dim=16))

    results = retriever.search("\nret2libc leak libc", limit=5)

    assert results[0].score == pytest.approx(1.0, abs=1e-5)


def test_retriever_rejects_manifest_count_mismatch(tmp_path: Path) -> None:
    index_dir, manifest_path = _make_index(tmp_path)
    manifest = build_manifest(
        [
            _chunk("ret2libc leak libc", "knowledge:demo:section-a"),
            _chunk("docker escape", "knowledge:demo:section-b"),
        ],
        provider=StubEmbeddingProvider(dim=16),
        table="chunks",
    )
    broken = replace(
        manifest,
        counts={**manifest.counts, "chunk_count": 999},
    )
    from indexing.manifest import write_manifest

    write_manifest(manifest_path, broken)

    with pytest.raises(IndexMismatchError, match="chunk_count"):
        DenseRetriever(index_dir, manifest_path, StubEmbeddingProvider(dim=16))


def test_retriever_filters_by_source_type(tmp_path: Path) -> None:
    index_dir, manifest_path = _make_index(tmp_path)
    retriever = DenseRetriever(index_dir, manifest_path, StubEmbeddingProvider(dim=16))

    assert retriever.search("ret2libc", filters={"source_type": "exp"}) == []


def test_retriever_rejects_dimension_mismatch(tmp_path: Path) -> None:
    index_dir, manifest_path = _make_index(tmp_path)

    with pytest.raises(IndexMismatchError, match="维度"):
        DenseRetriever(index_dir, manifest_path, StubEmbeddingProvider(dim=8))


def test_search_records_deduplicates(tmp_path: Path) -> None:
    index_dir, manifest_path = _make_index(tmp_path)
    retriever = DenseRetriever(index_dir, manifest_path, StubEmbeddingProvider(dim=16))

    records = retriever.search_records("ret2libc", limit=5)

    assert len(records) == 1
    assert records[0]["record_id"] == "knowledge:demo"


def test_build_where_supports_multiple_values() -> None:
    assert build_where({"challenge": ["web", "Web"]}) == "challenge IN ('Web', 'web')"
    # 去重后只剩一个值，退回等号写法。
    assert build_where({"kind": ["fail", "fail"]}) == "kind = 'fail'"
    assert (
        build_where({"challenge": ["Web", "web"], "source_type": "exp"})
        == "challenge IN ('Web', 'web') and source_type = 'exp'"
    )


def test_build_where_rejects_empty_or_non_string_values() -> None:
    with pytest.raises(ValueError, match="空序列"):
        build_where({"kind": []})
    with pytest.raises(ValueError, match="非空字符串"):
        build_where({"kind": ["fail", 1]})  # type: ignore[list-item]


def test_retriever_filters_by_multiple_challenge_values(tmp_path: Path) -> None:
    index_dir, manifest_path = _make_index(tmp_path)
    retriever = DenseRetriever(index_dir, manifest_path, StubEmbeddingProvider(dim=16))

    assert len(retriever.search("ret2libc", filters={"challenge": ["Web", "web"]})) == 2
    assert retriever.search("ret2libc", filters={"challenge": ["Web"]}) == []