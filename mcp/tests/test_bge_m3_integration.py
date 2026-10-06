from pathlib import Path

import pytest

from ctf_vector_db.chunker import chunk_record
from ctf_vector_db.embeddings import BgeM3EmbeddingProvider
from ctf_vector_db.loader import load_exp_records
from ctf_vector_db.search import rows_to_results
from ctf_vector_db.store import LanceDbStore, chunks_to_rows

MCP_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[2]
MODEL_DIR = MCP_ROOT / "embedding_model" / "bge-m3"
EXP_DIR = REPO_ROOT / "exp"

pytest.importorskip("FlagEmbedding")


@pytest.mark.skipif(not (MODEL_DIR / "config.json").exists(), reason="bge-m3 model is not downloaded locally")
def test_bge_m3_provider_encodes_1024_dim_vectors():
    provider = BgeM3EmbeddingProvider(MODEL_DIR, use_fp16=False, max_length=512)

    vectors = provider.encode(["canary leak ret2libc", "格式化字符串 GOT 覆盖"])

    assert provider.name == "BAAI/bge-m3"
    assert provider.dim == 1024
    assert len(vectors) == 2
    assert {len(vector) for vector in vectors} == {1024}


@pytest.mark.skipif(not (MODEL_DIR / "config.json").exists(), reason="bge-m3 model is not downloaded locally")
def test_bge_m3_vectors_work_with_lancedb_hybrid_search(tmp_path):
    records, _ = load_exp_records(EXP_DIR)
    deepvoid = next(record for record in records if record.name == "DeepVoid")
    chunks = chunk_record(deepvoid, version=1)
    provider = BgeM3EmbeddingProvider(MODEL_DIR, use_fp16=False, max_length=512)
    vectors = provider.encode([chunk.content for chunk in chunks])
    rows = chunks_to_rows(chunks, vectors)
    store = LanceDbStore(tmp_path)
    store.replace_all(rows)

    query_vector = provider.encode(["canary 泄露 ret2libc"])[0]
    results = rows_to_results(
        store.hybrid_search(
            query="canary 泄露 ret2libc",
            vector=query_vector,
            challenge="Pwn",
            kind="access",
            limit=3,
        )
    )

    assert results
    assert all(result["kind"] == "access" for result in results)
    assert all(result["challenge"] == "Pwn" for result in results)
    assert any(result["id"].startswith("exp:pwn:deepvoid:access-") for result in results)
