import math

import pytest

from ctf_vector_db.embeddings import (
    BgeM3EmbeddingProvider,
    DeterministicEmbeddingProvider,
    EmbeddingError,
)


def test_deterministic_embedding_provider_is_stable_and_normalized():
    provider = DeterministicEmbeddingProvider(dim=16)

    first = provider.encode(["canary leak", "format string"])
    second = provider.encode(["canary leak", "format string"])

    assert first == second
    assert len(first) == 2
    assert len(first[0]) == 16
    assert math.isclose(sum(value * value for value in first[0]), 1.0, rel_tol=1e-6)


def test_deterministic_embedding_provider_handles_empty_input():
    provider = DeterministicEmbeddingProvider(dim=16)

    assert provider.encode([]) == []


def test_bge_provider_fails_fast_when_model_directory_missing(tmp_path):
    missing = tmp_path / "bge-m3"

    with pytest.raises(EmbeddingError, match="embedding model directory does not exist"):
        BgeM3EmbeddingProvider(missing)
