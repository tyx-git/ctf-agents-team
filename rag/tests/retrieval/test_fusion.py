"""RRF 融合公式、去重与权重测试。"""

from __future__ import annotations

import pytest

from retrieval.dense import RetrievedChunk
from retrieval.fusion import rrf_fuse


def _chunk(chunk_id: str, score: float = 1.0) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_id=chunk_id,
        record_id=chunk_id.rsplit(":", 1)[0],
        score=score,
        source_type="exp",
        source_path="exp/pwn/pwn.jsonl",
        source_line=1,
        kind="access",
        evidence_role="positive",
        name=chunk_id,
        content="content",
    )


def test_rrf_fuses_ranks_and_deduplicates() -> None:
    a = _chunk("a", 0.9)
    b = _chunk("b", 0.8)
    c = _chunk("c", 0.7)

    fused = rrf_fuse([a, b, a], [b, c])

    assert [item.chunk.chunk_id for item in fused] == ["b", "a", "c"]
    by_id = {item.chunk.chunk_id: item for item in fused}
    assert by_id["b"].score == pytest.approx(1 / 62 + 1 / 61)
    assert by_id["b"].dense_rank == 2
    assert by_id["b"].fts_rank == 1
    assert by_id["b"].sources == ("dense", "fts")
    assert by_id["b"].dense_score == pytest.approx(0.8)
    assert by_id["b"].fts_score == pytest.approx(0.8)
    assert by_id["a"].score == pytest.approx(1 / 61)


def test_rrf_applies_weights() -> None:
    a = _chunk("a")
    b = _chunk("b")

    fused = rrf_fuse([a, b], [b], dense_weight=2.0, fts_weight=1.0)

    by_id = {item.chunk.chunk_id: item for item in fused}
    assert by_id["a"].score == pytest.approx(2.0 / 61)
    assert by_id["b"].score == pytest.approx(2.0 / 62 + 1.0 / 61)
    assert by_id["b"].score > by_id["a"].score


def test_rrf_rejects_invalid_parameters() -> None:
    with pytest.raises(ValueError, match="k"):
        rrf_fuse([], [], k=0)
    with pytest.raises(ValueError, match="weights"):
        rrf_fuse([], [], dense_weight=-1)
