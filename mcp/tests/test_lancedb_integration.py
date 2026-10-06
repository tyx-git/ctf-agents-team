from pathlib import Path

import pytest

from ctf_vector_db.chunker import chunk_records
from ctf_vector_db.embeddings import DeterministicEmbeddingProvider
from ctf_vector_db.loader import load_exp_records
from ctf_vector_db.store import LanceDbStore, chunks_to_rows
from ctf_vector_db.tools import build_exp_index, search_exp, search_success
from ctf_vector_db.config import Settings

pytest.importorskip("lancedb")

REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"


def make_rows(limit_records=2):
    records, _ = load_exp_records(EXP_DIR)
    chunks = chunk_records(records[:limit_records], version=1)
    vectors = DeterministicEmbeddingProvider(dim=32).encode([chunk.content for chunk in chunks])
    return chunks_to_rows(chunks, vectors)


def test_lancedb_replace_all_and_all_rows(tmp_path):
    store = LanceDbStore(tmp_path)
    rows = make_rows(limit_records=2)

    written = store.replace_all(rows)
    loaded = store.all_rows()

    assert written == len(rows)
    assert store.count_rows() == len(rows)
    assert len(loaded) == len(rows)
    assert {row["id"] for row in loaded} == {row["id"] for row in rows}


def test_lancedb_delete_ids(tmp_path):
    store = LanceDbStore(tmp_path)
    rows = make_rows(limit_records=2)
    store.replace_all(rows)

    deleted = store.delete_ids([rows[0]["id"]])

    assert deleted == 1
    assert store.count_rows() == len(rows) - 1
    assert rows[0]["id"] not in {row["id"] for row in store.all_rows()}


def test_lancedb_add_rows(tmp_path):
    store = LanceDbStore(tmp_path)
    rows = make_rows(limit_records=2)
    first, rest = rows[:1], rows[1:]
    store.replace_all(first)

    added = store.add_rows(rest)

    assert added == len(rest)
    assert store.count_rows() == len(rows)


def test_lancedb_hybrid_search_with_filters(tmp_path):
    store = LanceDbStore(tmp_path)
    rows = make_rows(limit_records=20)
    store.replace_all(rows)
    query_vector = DeterministicEmbeddingProvider(dim=32).encode(["canary"])[0]

    results = store.hybrid_search(query="canary", vector=query_vector, challenge="Pwn", kind="access", limit=5)

    assert results
    assert all(row["challenge"] == "Pwn" for row in results)
    assert all(row["kind"] == "access" for row in results)
    assert all("_relevance_score" in row for row in results)


def test_tools_search_uses_lancedb_hybrid_path(tmp_path):
    settings = Settings(
        exp_dir=EXP_DIR,
        index_dir=tmp_path,
        manifest_path=tmp_path / "index_manifest.json",
        embedding_model_path=tmp_path / "embedding_model" / "bge-m3",
        embedding_model_name="deterministic-test",
        chunker_version=1,
    )
    provider = DeterministicEmbeddingProvider(dim=32)
    store = LanceDbStore(tmp_path)
    build_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)

    results = search_success(query="canary", challenge="Pwn", settings=settings, embedding_provider=provider, store=store)

    assert results["count"] > 0
    assert all(result["kind"] == "access" for result in results["results"])
    assert all(result["challenge"] == "Pwn" for result in results["results"])


def test_tools_search_allows_lancedb_general_search(tmp_path):
    settings = Settings(
        exp_dir=EXP_DIR,
        index_dir=tmp_path,
        manifest_path=tmp_path / "index_manifest.json",
        embedding_model_path=tmp_path / "embedding_model" / "bge-m3",
        embedding_model_name="deterministic-test",
        chunker_version=1,
    )
    provider = DeterministicEmbeddingProvider(dim=32)
    store = LanceDbStore(tmp_path)
    build_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)

    results = search_exp(query="canary", challenge="Pwn", settings=settings, embedding_provider=provider, store=store)

    assert results["count"] > 0
    assert all(result["challenge"] == "Pwn" for result in results["results"])
