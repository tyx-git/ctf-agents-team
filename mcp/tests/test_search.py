from pathlib import Path

import pytest

from ctf_vector_db.chunker import chunk_records
from ctf_vector_db.embeddings import DeterministicEmbeddingProvider
from ctf_vector_db.loader import load_exp_records
from ctf_vector_db.search import SearchError, ensure_index_exists, ensure_index_fresh, filter_rows, memory_search
from ctf_vector_db.store import chunks_to_rows


REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"


def make_rows():
    records, _ = load_exp_records(EXP_DIR)
    chunks = chunk_records(records, version=1)
    vectors = DeterministicEmbeddingProvider(dim=32).encode([chunk.content for chunk in chunks])
    return chunks_to_rows(chunks, vectors)


def test_filter_rows_by_kind_and_challenge():
    rows = make_rows()

    filtered = filter_rows(rows, kind="fail", challenge="Pwn")

    assert filtered
    assert all(row["kind"] == "fail" for row in filtered)
    assert all(row["challenge"] == "Pwn" for row in filtered)


def test_filter_rows_by_technique_tag():
    rows = make_rows()

    filtered = filter_rows(rows, technique_tag=["ret2libc"])

    assert filtered
    assert all("ret2libc" in row["technique_tag"] for row in filtered)


def test_memory_search_returns_structured_results():
    rows = make_rows()

    results = memory_search(rows, query="canary", challenge="Pwn", limit=3)

    assert results
    assert len(results) <= 3
    for result in results:
        assert {"id", "score", "challenge", "name", "technique_tag", "content"} <= set(result)
        assert result["challenge"] == "Pwn"


def test_memory_search_failures_include_failure_fields():
    rows = make_rows()

    results = memory_search(rows, query="失败", kind="fail", limit=5)

    assert results
    for result in results:
        assert result["kind"] == "fail"
        assert "approach" in result
        assert "why_failed" in result
        assert "lesson" in result


def test_memory_search_rejects_empty_query():
    with pytest.raises(SearchError, match="query must not be empty"):
        memory_search([], query="")


def test_index_guards_raise_clear_errors():
    with pytest.raises(SearchError, match="build_exp_index"):
        ensure_index_exists(False)
    with pytest.raises(SearchError, match="update_exp_index"):
        ensure_index_fresh(True)


def test_index_guards_allow_valid_state():
    ensure_index_exists(True)
    ensure_index_fresh(False)
