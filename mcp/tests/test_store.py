from pathlib import Path

import pytest

from ctf_vector_db.embeddings import DeterministicEmbeddingProvider
from ctf_vector_db.loader import load_exp_records
from ctf_vector_db.chunker import chunk_record
from ctf_vector_db.store import LanceDbStore, StoreError, chunks_to_rows


REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"


def test_chunks_to_rows_serializes_expected_fields():
    records, _ = load_exp_records(EXP_DIR)
    chunks = chunk_record(records[0], version=1)
    vectors = DeterministicEmbeddingProvider(dim=32).encode([chunk.content for chunk in chunks])

    rows = chunks_to_rows(chunks, vectors)

    assert len(rows) == len(chunks)
    assert rows[0]["id"] == chunks[0].id
    assert rows[0]["content"] == chunks[0].content
    assert len(rows[0]["vector"]) == 32
    assert "artifacts" not in rows[0]
    assert "chunk_type" not in rows[0]
    assert "source_file" not in rows[0]


def test_chunks_to_rows_rejects_length_mismatch():
    records, _ = load_exp_records(EXP_DIR)
    chunks = chunk_record(records[0], version=1)

    with pytest.raises(ValueError, match="length mismatch"):
        chunks_to_rows(chunks, [])


def test_lancedb_store_reports_missing_optional_dependency_if_unavailable(tmp_path):
    try:
        import lancedb  # noqa: F401
    except ImportError:
        with pytest.raises(StoreError, match="lancedb is not installed"):
            LanceDbStore(tmp_path)
    else:
        store = LanceDbStore(tmp_path)
        assert store.count_rows() == 0
