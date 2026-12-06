"""HybridRetriever 的端到端与三态测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from retrieval.dense import RetrievedChunk
from retrieval.fusion import FusedChunk
from retrieval.hybrid import (
    HybridRetriever,
    RetrievalState,
    Thresholds,
    classify_state,
)
from retrieval.records import RecordHit
from evaluation.retrieval import evaluate_query
from support import build_tiny_index


def _record(confidence: float, *, exact_name: bool = False) -> RecordHit:
    chunk = RetrievedChunk(
        chunk_id="r:a",
        record_id="r",
        score=0.5,
        source_type="knowledge",
        source_path="knowledge/doc.md",
        source_line=1,
        kind="section",
        evidence_role="reference",
        name="Doc",
        content="content",
    )
    fused = FusedChunk(
        chunk=chunk,
        score=0.03,
        dense_rank=1,
        fts_rank=1,
        sources=("dense", "fts"),
        dense_score=confidence,
    )
    return RecordHit(
        record_id="r",
        score=0.03,
        best_chunk=fused,
        chunks=(fused,),
        source_type="knowledge",
        name="Doc",
        source_path="knowledge/doc.md",
        source_line=1,
        confidence=confidence,
        exact_name=exact_name,
    )


def test_classify_state_three_bands_and_exact_name_override() -> None:
    thresholds = Thresholds(answer=0.7, weak=0.6)

    assert classify_state([], thresholds) is RetrievalState.NO_ANSWER
    assert classify_state([_record(0.5)], thresholds) is RetrievalState.NO_ANSWER
    assert (
        classify_state([_record(0.65)], thresholds)
        is RetrievalState.INSUFFICIENT_EVIDENCE
    )
    assert classify_state([_record(0.8)], thresholds) is RetrievalState.GROUNDED
    assert (
        classify_state([_record(0.1, exact_name=True)], thresholds)
        is RetrievalState.GROUNDED
    )


def test_hybrid_end_to_end(tmp_path: Path) -> None:
    index_dir, manifest_path, provider = build_tiny_index(tmp_path)
    retriever = HybridRetriever(
        index_dir,
        manifest_path,
        provider,
        thresholds=Thresholds(answer=0.0, weak=0.0),
    )

    result = retriever.retrieve("格式化字符串", limit=10)

    assert result.state is RetrievalState.GROUNDED
    assert result.records
    assert result.chunks
    assert result.diagnostics["dense_candidates"] >= 1
    assert result.diagnostics["fts_candidates"] >= 1
    assert result.diagnostics["state"] == "grounded"
    assert all(record.record_id for record in retriever.search_records("格式化字符串"))


def test_hybrid_no_answer_and_filter_miss(tmp_path: Path) -> None:
    index_dir, manifest_path, provider = build_tiny_index(tmp_path)
    retriever = HybridRetriever(
        index_dir,
        manifest_path,
        provider,
        thresholds=Thresholds(answer=1.2, weak=1.1),
    )

    assert retriever.retrieve("完全无关主题").state is RetrievalState.NO_ANSWER
    assert (
        retriever.retrieve(
            "JWT",
            filters={"challenge": "Mobile"},
        ).state
        is RetrievalState.NO_ANSWER
    )


def test_hybrid_rejects_invalid_configuration(tmp_path: Path) -> None:
    index_dir, manifest_path, provider = build_tiny_index(tmp_path)

    with pytest.raises(ValueError, match="weak"):
        Thresholds(answer=0.1, weak=0.2)
    with pytest.raises(ValueError, match="candidate_limit"):
        HybridRetriever(index_dir, manifest_path, provider, candidate_limit=0)


def test_evaluate_query_uses_hybrid_state(tmp_path: Path) -> None:
    index_dir, manifest_path, provider = build_tiny_index(tmp_path)
    retriever = HybridRetriever(
        index_dir,
        manifest_path,
        provider,
        thresholds=Thresholds(answer=0.0, weak=0.0),
    )
    query = {
        "query_id": "tiny-answer",
        "query": "格式化字符串",
        "expected_record_ids": ["exp:pwn:demo-rop"],
        "expected_kinds": ["access"],
        "requires_no_answer": False,
    }

    outcome = evaluate_query(retriever, query, k=10)

    assert outcome.state == "grounded"
    assert outcome.metrics["grounded"] is True
    assert outcome.diagnostics["top_confidence"] >= 0.0
