"""manifest 统计、序列化与指纹测试。"""

from __future__ import annotations

from pathlib import Path

from chunking.common import build_chunk
from indexing.manifest import (
    build_manifest,
    load_manifest,
    manifest_to_dict,
    write_manifest,
)
from support import StubEmbeddingProvider


def _chunk(
    *,
    chunk_id: str,
    record_id: str,
    source_type: str,
    source_path: str,
    record_hash: str,
    kind: str,
    role: str,
    tokens: int,
):
    # 直接构造 Chunk，不经过切块器；本测试只关心 manifest 聚合。
    chunk = build_chunk(
        chunk_id=chunk_id,
        record_id=record_id,
        source_type=source_type,
        source_path=source_path,
        source_line=1,
        challenge="Pwn",
        name=record_id,
        technique="demo",
        status="solved",
        categories=["pwn"],
        tags=[],
        kind=kind,
        evidence_role=role,
        item_index=0,
        part_index=0,
        content="x" * 3,
        context_header="header",
        record_hash=record_hash,
    )
    # token_count 由 build_chunk 计算；这里用替换后的对象模拟不同长度。
    from dataclasses import replace

    return replace(chunk, token_count=tokens)


def test_manifest_groups_records_and_counts() -> None:
    provider = StubEmbeddingProvider(dim=4)
    chunks = [
        _chunk(
            chunk_id="exp:pwn:a:access-0",
            record_id="exp:pwn:a",
            source_type="exp",
            source_path="exp/pwn/pwn.jsonl",
            record_hash="a" * 64,
            kind="access",
            role="positive",
            tokens=100,
        ),
        _chunk(
            chunk_id="exp:pwn:a:fail-0",
            record_id="exp:pwn:a",
            source_type="exp",
            source_path="exp/pwn/pwn.jsonl",
            record_hash="a" * 64,
            kind="fail",
            role="negative",
            tokens=200,
        ),
        _chunk(
            chunk_id="knowledge:doc:section-x",
            record_id="knowledge:doc",
            source_type="knowledge",
            source_path="knowledge/doc.md",
            record_hash="b" * 64,
            kind="section",
            role="reference",
            tokens=300,
        ),
    ]

    manifest = build_manifest(
        chunks,
        provider=provider,
        table="chunks",
        created_at="2026-12-04T00:00:00+00:00",
    )

    assert manifest.counts["record_count"] == 2
    assert manifest.counts["chunk_count"] == 3
    assert manifest.counts["by_source"] == {"exp": 2, "knowledge": 1}
    assert manifest.counts["by_kind"] == {"access": 1, "fail": 1, "section": 1}
    assert manifest.counts["token_p50"] == 200
    assert manifest.counts["token_max"] == 300
    assert manifest.records["exp:pwn:a"].chunk_ids == (
        "exp:pwn:a:access-0",
        "exp:pwn:a:fail-0",
    )
    assert manifest.records["exp:pwn:a"].record_hash == "a" * 64
    assert manifest.sources["exp"]["record_count"] == 1
    assert manifest.sources["exp"]["chunk_count"] == 2
    assert manifest.sources["knowledge"]["chunk_count"] == 1
    assert manifest.embedding.dim == 4


def test_manifest_roundtrip_and_hash_changes_with_provider(tmp_path: Path) -> None:
    chunks = [
        _chunk(
            chunk_id="exp:pwn:a:access-0",
            record_id="exp:pwn:a",
            source_type="exp",
            source_path="exp/pwn/pwn.jsonl",
            record_hash="a" * 64,
            kind="access",
            role="positive",
            tokens=10,
        )
    ]
    first = build_manifest(
        chunks,
        provider=StubEmbeddingProvider(dim=4),
        table="chunks",
        created_at="2026-12-04T00:00:00+00:00",
    )
    second = build_manifest(
        chunks,
        provider=StubEmbeddingProvider(dim=8),
        table="chunks",
        created_at="2026-12-04T00:00:00+00:00",
    )

    assert first.index_hash != second.index_hash

    path = tmp_path / "manifest-test.json"
    write_manifest(path, first)
    loaded = load_manifest(path)

    assert loaded == first
    assert manifest_to_dict(loaded)["records"]["exp:pwn:a"]["chunk_ids"] == [
        "exp:pwn:a:access-0"
    ]
