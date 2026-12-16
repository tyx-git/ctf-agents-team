from __future__ import annotations

import json
from pathlib import Path

from chunking import chunk_records
from evaluation.structural import collect_stats
from sources.exp import load_exp_records
from sources.knowledge import load_knowledge_docs

RAG_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = RAG_ROOT.parent
EXP_DIR = REPO_ROOT / "exp"
KNOWLEDGE_DIR = REPO_ROOT / "knowledge"
QUERY_PATH = RAG_ROOT / "evaluation" / "queries.jsonl"

# 所有 query 都必需的字段；可回答题另外还要 reference_answer 与 key_points。
BASE_QUERY_FIELDS = {
    "query_id",
    "query",
    "filters",
    "expected_record_ids",
    "expected_chunk_ids",
    "expected_kinds",
    "forbidden_record_ids",
    "requires_no_answer",
    "question_type",
    "difficulty",
    "notes",
}
OPTIONAL_QUERY_FIELDS = {
    "acceptable_record_ids",
    "related_record_ids",
    "reference_answer",
    "key_points",
}
REQUIRED_ANSWERABLE_FIELDS = {"reference_answer", "key_points"}
ALLOWED_FILTERS = {"source_type", "challenge", "status", "kind"}
VALID_SOURCE_TYPES = {"exp", "knowledge"}
VALID_KINDS = {"record", "access", "fail", "section"}
VALID_STATUS = {"solved", "partial"}
VALID_QUESTION_TYPES = {
    "single_hop",
    "conditional",
    "multi_hop",
    "negative",
    "unanswerable",
    "summary",
}
DIFFICULTY_KEYS = {"evidence_span", "hops", "ambiguity", "distractor_density"}
VALID_SPANS = {"single_chunk", "multi_chunk", "cross_document", "none"}
VALID_AMBIGUITY = {"clear", "ambiguous", "context_dependent"}
VALID_DENSITY = {"low", "medium", "high"}


def _load_queries() -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in QUERY_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_query_dataset_is_valid():
    queries = _load_queries()
    assert len(queries) >= 80

    no_answer_count = sum(1 for query in queries if query["requires_no_answer"])
    forbidden_count = sum(1 for query in queries if query["forbidden_record_ids"])
    clean_count = sum(
        1
        for query in queries
        if not query["requires_no_answer"] and not query["forbidden_record_ids"]
    )
    assert no_answer_count >= 30
    assert forbidden_count >= 20
    assert clean_count >= 5

    exp_records, _ = load_exp_records(EXP_DIR)
    docs, _ = load_knowledge_docs(KNOWLEDGE_DIR)
    chunks = chunk_records([*exp_records, *docs])
    record_ids = {chunk.record_id for chunk in chunks}
    chunk_ids = {chunk.chunk_id for chunk in chunks}

    seen: set[str] = set()
    for query in queries:
        query_id = query["query_id"]
        assert BASE_QUERY_FIELDS <= set(query), query_id
        assert set(query) <= BASE_QUERY_FIELDS | OPTIONAL_QUERY_FIELDS, query_id

        assert isinstance(query_id, str) and query_id
        assert query_id not in seen
        seen.add(query_id)

        assert isinstance(query["query"], str) and query["query"]
        assert isinstance(query["filters"], dict)
        assert set(query["filters"]) <= ALLOWED_FILTERS
        assert isinstance(query["expected_record_ids"], list)
        assert isinstance(query["expected_chunk_ids"], list)
        assert isinstance(query["expected_kinds"], list)
        assert isinstance(query["forbidden_record_ids"], list)
        assert isinstance(query["requires_no_answer"], bool)
        assert isinstance(query["notes"], str) and query["notes"]

        expected = set(query["expected_record_ids"])
        expected_chunks = set(query["expected_chunk_ids"])
        forbidden = set(query["forbidden_record_ids"])
        acceptable = set(query.get("acceptable_record_ids") or [])
        related = set(query.get("related_record_ids") or [])
        assert expected <= record_ids, query_id
        assert expected_chunks <= chunk_ids, query_id
        assert forbidden <= record_ids, query_id
        assert acceptable <= record_ids, query_id
        assert related <= record_ids, query_id
        assert expected.isdisjoint(forbidden), query_id
        assert forbidden.isdisjoint(acceptable | related), query_id

        if query["requires_no_answer"]:
            assert not expected, query_id
            assert not expected_chunks, query_id
            assert not query["expected_kinds"], query_id
            assert not forbidden, query_id
        else:
            assert expected, query_id
            assert query["expected_kinds"], query_id
            assert REQUIRED_ANSWERABLE_FIELDS <= set(query), query_id
            reference = query["reference_answer"]
            assert isinstance(reference, str) and reference.strip(), query_id
            points = query["key_points"]
            assert isinstance(points, list) and points, query_id
            assert all(isinstance(point, str) and point.strip() for point in points), query_id

        for kind in query["expected_kinds"]:
            assert kind in VALID_KINDS, query_id

        if "source_type" in query["filters"]:
            assert query["filters"]["source_type"] in VALID_SOURCE_TYPES, query_id
        if "status" in query["filters"]:
            assert query["filters"]["status"] in VALID_STATUS, query_id
        if "kind" in query["filters"]:
            assert query["filters"]["kind"] in VALID_KINDS, query_id

        for key in ("source_type", "challenge", "status", "kind"):
            if key in query["filters"]:
                assert isinstance(query["filters"][key], str) and query["filters"][key]


def test_query_question_types_match_difficulty():
    """题型与难度分层必须自洽，否则切片统计会把矛盾标签算进去。"""

    for query in _load_queries():
        query_id = query["query_id"]
        question_type = query["question_type"]
        difficulty = query["difficulty"]
        assert question_type in VALID_QUESTION_TYPES, query_id
        assert set(difficulty) == DIFFICULTY_KEYS, query_id
        assert difficulty["evidence_span"] in VALID_SPANS, query_id
        assert isinstance(difficulty["hops"], int) and difficulty["hops"] >= 0, query_id
        assert difficulty["ambiguity"] in VALID_AMBIGUITY, query_id
        assert difficulty["distractor_density"] in VALID_DENSITY, query_id

        # 不可回答 ⇔ unanswerable；两者的证据跨度与跳数必须都是“无”。
        assert query["requires_no_answer"] == (question_type == "unanswerable"), query_id
        if question_type == "unanswerable":
            assert difficulty["evidence_span"] == "none", query_id
            assert difficulty["hops"] == 0, query_id
        else:
            assert difficulty["evidence_span"] != "none", query_id

        if question_type == "single_hop":
            assert difficulty["hops"] == 0, query_id
            assert difficulty["evidence_span"] == "single_chunk", query_id
        elif question_type == "multi_hop":
            assert difficulty["hops"] >= 2, query_id
        elif question_type in {"conditional", "negative", "summary"}:
            assert difficulty["hops"] >= 1, query_id


def test_structural_stats_match_current_corpus():
    stats = collect_stats(EXP_DIR, KNOWLEDGE_DIR)

    assert stats["exp"]["records"] > 0
    assert stats["knowledge"]["docs"] > 0
    assert stats["chunks"]["total"] == (
        stats["exp"]["chunks"] + stats["knowledge"]["chunks"]
    )
    assert stats["chunks"]["unique_ids"] == stats["chunks"]["total"]
    assert stats["chunks"]["empty"] == 0
    assert stats["chunks"]["source_line_out_of_range"] == 0
    assert stats["chunks"]["missing_source_files"] == 0
    assert stats["knowledge"]["no_h2"] == 0
    assert stats["sections"]["h2_uncovered"] == 0
