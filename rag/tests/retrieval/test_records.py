"""record 聚合：最高分、coverage bonus、证据数上限。"""

from __future__ import annotations

import pytest

from retrieval.dense import RetrievedChunk
from retrieval.fusion import FusedChunk
from retrieval.records import aggregate_records


def _fused(
    chunk_id: str,
    record_id: str,
    score: float,
    *,
    sources: tuple[str, ...],
    dense_score: float | None = None,
) -> FusedChunk:
    chunk = RetrievedChunk(
        chunk_id=chunk_id,
        record_id=record_id,
        score=score,
        source_type="knowledge",
        source_path="knowledge/doc.md",
        source_line=1,
        kind="section",
        evidence_role="reference",
        name=record_id,
        content="content",
    )
    return FusedChunk(
        chunk=chunk,
        score=score,
        dense_rank=1 if "dense" in sources else None,
        fts_rank=1 if "fts" in sources else None,
        sources=sources,
        dense_score=dense_score,
    )


def test_aggregate_keeps_best_and_two_chunks() -> None:
    a = _fused("r1:a", "r1", 0.034, sources=("dense", "fts"), dense_score=0.9)
    b = _fused("r1:b", "r1", 0.031, sources=("fts",))
    c = _fused("r2:c", "r2", 0.033, sources=("dense",), dense_score=0.8)

    records = aggregate_records([a, b, c], limit=10)

    assert [record.record_id for record in records] == ["r1", "r2"]
    assert records[0].score == pytest.approx(0.035)
    assert records[0].confidence == pytest.approx(0.9)
    assert records[0].best_chunk.chunk.chunk_id == "r1:a"
    assert [item.chunk.chunk_id for item in records[0].chunks] == ["r1:a", "r1:b"]
    assert records[1].score == pytest.approx(0.033)


def test_aggregate_max_chunks_one() -> None:
    a = _fused("r1:a", "r1", 0.034, sources=("dense",))
    b = _fused("r1:b", "r1", 0.031, sources=("fts",))

    records = aggregate_records([a, b], max_chunks=1)

    assert len(records[0].chunks) == 1


def test_aggregate_limit_and_validation() -> None:
    a = _fused("r1:a", "r1", 0.034, sources=("dense",))
    b = _fused("r2:b", "r2", 0.033, sources=("dense",))

    assert [record.record_id for record in aggregate_records([a, b], limit=1)] == ["r1"]
    with pytest.raises(ValueError, match="limit"):
        aggregate_records([], limit=0)
    with pytest.raises(ValueError, match="max_chunks"):
        aggregate_records([], max_chunks=0)
