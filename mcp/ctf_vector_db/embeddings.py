"""Embedding providers for ctf-vector-db."""

from __future__ import annotations

import hashlib
import math
from abc import ABC, abstractmethod
from pathlib import Path


class EmbeddingError(RuntimeError):
    """Raised when embeddings cannot be generated."""


class EmbeddingProvider(ABC):
    name: str
    dim: int

    @abstractmethod
    def encode(self, texts: list[str]) -> list[list[float]]:
        """Encode text strings into normalized dense vectors."""


class DeterministicEmbeddingProvider(EmbeddingProvider):
    """Small deterministic provider for tests and offline dry runs.

    It is not semantically meaningful; it only makes store/search code testable
    without downloading a model.
    """

    def __init__(self, dim: int = 32, name: str = "deterministic-test") -> None:
        self.dim = dim
        self.name = name

    def encode(self, texts: list[str]) -> list[list[float]]:
        return [_normalize(_hash_vector(text, self.dim)) for text in texts]


class BgeM3EmbeddingProvider(EmbeddingProvider):
    """Local BAAI/bge-m3 embedding provider loaded from mcp/embedding_model.

    Performance note: First encode() call triggers model load (~8s on typical hardware).
    Subsequent calls reuse the loaded model with <1s latency per batch.
    For persistent fast queries, keep the provider instance alive.
    """

    def __init__(self, model_path: str | Path, use_fp16: bool = True, max_length: int = 8192) -> None:
        self.model_path = Path(model_path)
        self.name = "BAAI/bge-m3"
        self.dim = 1024
        self.max_length = max_length
        self._model = None  # Lazy load on first encode()

        if not self.model_path.exists():
            raise EmbeddingError(
                f"embedding model directory does not exist: {self.model_path}. "
                "Place BAAI/bge-m3 under mcp/embedding_model/bge-m3 first."
            )

        try:
            from FlagEmbedding import BGEM3FlagModel  # type: ignore
            self._model_class = BGEM3FlagModel
        except ImportError as exc:
            raise EmbeddingError("FlagEmbedding is not installed; install mcp[vector] first") from exc

        self._use_fp16 = use_fp16

    def encode(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []

        # Lazy load model on first call
        if self._model is None:
            self._model = self._model_class(str(self.model_path), use_fp16=self._use_fp16)

        output = self._model.encode(
            texts,
            batch_size=12,
            max_length=self.max_length,
            return_dense=True,
            return_sparse=False,
            return_colbert_vecs=False,
        )
        vectors = output["dense_vecs"]
        return [list(map(float, vector)) for vector in vectors]


def _hash_vector(text: str, dim: int) -> list[float]:
    values: list[float] = []
    counter = 0
    while len(values) < dim:
        digest = hashlib.sha256(f"{counter}:{text}".encode("utf-8")).digest()
        for byte in digest:
            values.append((byte / 255.0) * 2.0 - 1.0)
            if len(values) == dim:
                break
        counter += 1
    return values


def _normalize(vector: list[float]) -> list[float]:
    norm = math.sqrt(sum(value * value for value in vector))
    if norm == 0:
        return vector
    return [value / norm for value in vector]
