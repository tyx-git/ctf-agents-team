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

REQUIRED_QUERY_FIELDS = {
    "query_id",
    "query",
    "filters",
    "expected_record_ids",
    "expected_chunk_ids",
    "expected_kinds",
    "forbidden_record_ids",
    "requires_no_answer",
    "notes",
}
ALLOWED_FILTERS = {"source_type", "challenge", "status", "kind"}
VALID_SOURCE_TYPES = {"exp", "knowledge"}
VALID_KINDS = {"record", "access", "fail", "section"}
VALID_STATUS = {"solved", "partial"}


def _load_queries() -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in QUERY_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_query_dataset_is_valid():
    queries = _load_queries()
    assert len(queries) >= 55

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
        assert REQUIRED_QUERY_FIELDS <= set(query), query
        assert set(query) <= REQUIRED_QUERY_FIELDS, query

        query_id = query["query_id"]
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
        assert isinstance(query["notes"], str)

        expected = set(query["expected_record_ids"])
        expected_chunks = set(query["expected_chunk_ids"])
        forbidden = set(query["forbidden_record_ids"])
        assert expected <= record_ids, query_id
        assert expected_chunks <= chunk_ids, query_id
        assert forbidden <= record_ids, query_id
        assert expected.isdisjoint(forbidden), query_id

        if query["requires_no_answer"]:
            assert not expected, query_id
            assert not expected_chunks, query_id
            assert not query["expected_kinds"], query_id
        else:
            assert expected, query_id
            assert query["expected_kinds"], query_id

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
