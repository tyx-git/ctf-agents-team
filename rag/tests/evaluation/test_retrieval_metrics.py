"""检索指标与评测逻辑的单元测试。"""

from __future__ import annotations

import math

from evaluation.retrieval import (
    evaluate_queries,
    evaluate_query,
    ndcg_at_k,
    precision_at_k,
    recall_at_k,
    reciprocal_rank,
)
from retrieval.dense import RetrievedChunk


def test_recall_at_k_counts_expected_hits() -> None:
    ranked = ["a", "b", "c", "d"]
    assert recall_at_k(ranked, ["b", "d"], 3) == 0.5
    assert recall_at_k(ranked, ["d"], 2) == 0.0
    assert recall_at_k(ranked, [], 5) == 0.0


def test_precision_at_k_divides_by_k_not_hit_count() -> None:
    ranked = ["a", "b", "c", "d"]
    assert precision_at_k(ranked, ["a", "b"], 4) == 0.5
    assert precision_at_k(ranked, ["a", "b"], 2) == 1.0


def test_reciprocal_rank_uses_first_hit() -> None:
    assert reciprocal_rank(["a", "b", "c"], ["c"]) == 1 / 3
    assert reciprocal_rank(["a", "b"], ["z"]) == 0.0
    assert reciprocal_rank([], ["a"]) == 0.0


def test_ndcg_at_k_is_one_for_ideal_order() -> None:
    assert math.isclose(ndcg_at_k(["a", "b"], ["a", "b"], 2), 1.0)
    assert ndcg_at_k(["x", "x"], ["a"], 2) == 0.0
    # 二元相关性下，相关项之间的相对顺序不影响 nDCG；但相关项被挤到第 2 位会降分。
    assert ndcg_at_k(["x", "a"], ["a"], 2) < 1.0


class _FakeRetriever:
    def __init__(self, chunks: list[RetrievedChunk]) -> None:
        self.chunks = chunks

    def search(self, query: str, *, limit: int, filters=None):
        del query, filters
        return self.chunks[:limit]


def _chunk(record_id: str, chunk_id: str, score: float) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_id=chunk_id,
        record_id=record_id,
        score=score,
        source_type="exp",
        source_path="exp/crypto/crypto.jsonl",
        source_line=1,
        kind="access",
        evidence_role="positive",
        name="demo",
        content="demo content",
    )


def test_evaluate_query_reports_forbidden_hits() -> None:
    retriever = _FakeRetriever(
        [
            _chunk("exp:crypto:maybeeasyrsa", "exp:crypto:maybeeasyrsa:access-0", 0.9),
            _chunk("exp:pwn:stack-pwn", "exp:pwn:stack-pwn:access-0", 0.8),
        ]
    )
    query = {
        "query_id": "q1",
        "query": "demo",
        "filters": {},
        "expected_record_ids": ["exp:crypto:maybeeasyrsa"],
        "expected_chunk_ids": [],
        "expected_kinds": ["access"],
        "forbidden_record_ids": ["exp:pwn:stack-pwn"],
        "requires_no_answer": False,
    }

    outcome = evaluate_query(retriever, query, k=2)

    assert outcome.metrics["forbidden_leakage"] == 0.5
    assert outcome.diagnostics["forbidden_hits"] == ["exp:pwn:stack-pwn"]


def test_evaluate_query_without_forbidden_has_none() -> None:
    retriever = _FakeRetriever(
        [_chunk("exp:crypto:maybeeasyrsa", "exp:crypto:maybeeasyrsa:access-0", 0.9)]
    )
    query = {
        "query_id": "q2",
        "query": "demo",
        "filters": {},
        "expected_record_ids": ["exp:crypto:maybeeasyrsa"],
        "expected_chunk_ids": [],
        "expected_kinds": ["access"],
        "forbidden_record_ids": [],
        "requires_no_answer": False,
    }

    outcome = evaluate_query(retriever, query, k=1)

    assert outcome.metrics["forbidden_leakage"] is None


def test_aggregate_forbidden_leakage_ignores_queries_without_forbidden() -> None:
    retriever = _FakeRetriever(
        [
            _chunk("exp:crypto:maybeeasyrsa", "exp:crypto:maybeeasyrsa:access-0", 0.9),
            _chunk("exp:pwn:stack-pwn", "exp:pwn:stack-pwn:access-0", 0.8),
        ]
    )
    with_forbidden = {
        "query_id": "q1",
        "query": "demo",
        "filters": {},
        "expected_record_ids": ["exp:crypto:maybeeasyrsa"],
        "expected_chunk_ids": [],
        "expected_kinds": ["access"],
        "forbidden_record_ids": ["exp:pwn:stack-pwn"],
        "requires_no_answer": False,
    }
    without_forbidden = {
        "query_id": "q2",
        "query": "demo",
        "filters": {},
        "expected_record_ids": ["exp:crypto:maybeeasyrsa"],
        "expected_chunk_ids": [],
        "expected_kinds": ["access"],
        "forbidden_record_ids": [],
        "requires_no_answer": False,
    }

    report = evaluate_queries(
        retriever,
        [with_forbidden, without_forbidden],
        k=2,
        candidate_limit=2,
    )

    assert report["aggregate"]["forbidden_leakage"] == 0.5


def test_queries_sha256_normalizes_line_endings(tmp_path) -> None:
    from evaluation.thresholds import queries_sha256

    lf = tmp_path / "lf.jsonl"
    crlf = tmp_path / "crlf.jsonl"
    lf.write_bytes(b'{"query_id": "q1"}\n{"query_id": "q2"}\n')
    crlf.write_bytes(b'{"query_id": "q1"}\r\n{"query_id": "q2"}\r\n')

    assert queries_sha256(lf) == queries_sha256(crlf)
    assert queries_sha256(tmp_path / "missing.jsonl") is None


def test_evaluate_queries_records_file_fingerprint(tmp_path) -> None:
    from evaluation.thresholds import queries_sha256

    retriever = _FakeRetriever(
        [_chunk("exp:crypto:maybeeasyrsa", "exp:crypto:maybeeasyrsa:access-0", 0.9)]
    )
    queries_path = tmp_path / "queries.jsonl"
    queries_path.write_bytes(b'{"query_id": "q1"}\n')
    query = {
        "query_id": "q1",
        "query": "demo",
        "filters": {},
        "expected_record_ids": ["exp:crypto:maybeeasyrsa"],
        "expected_chunk_ids": [],
        "expected_kinds": ["access"],
        "forbidden_record_ids": [],
        "requires_no_answer": False,
    }

    report = evaluate_queries(
        retriever, [query], k=2, candidate_limit=2, queries_path=queries_path
    )

    assert report["queries_sha256"] == queries_sha256(queries_path)