"""Embedding provider 实现。"""

from embeddings.base import EmbeddingProvider
from embeddings.bge_m3 import BgeM3EmbeddingProvider

__all__ = ["BgeM3EmbeddingProvider", "EmbeddingProvider"]