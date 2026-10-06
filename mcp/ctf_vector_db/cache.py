"""Persistent embedding provider cache for ctf-vector-db MCP server.

Usage:
    provider = get_cached_provider()  # Reuses loaded model across tool calls
"""

from __future__ import annotations

from pathlib import Path

from .config import get_settings
from .embeddings import BgeM3EmbeddingProvider, EmbeddingProvider

_PROVIDER_CACHE: dict[str, EmbeddingProvider] = {}


def get_cached_provider(
    model_path: str | Path | None = None,
    use_fp16: bool = True,
    max_length: int = 8192,
) -> BgeM3EmbeddingProvider:
    """Get or create cached embedding provider.

    The provider is cached by model_path to avoid reloading the model
    on every MCP tool invocation. Model load takes ~8s on first call;
    subsequent calls return instantly.

    Args:
        model_path: Path to local model directory; defaults to settings
        use_fp16: Use FP16 precision (faster, lower memory)
        max_length: Maximum token length for input texts

    Returns:
        Cached provider instance with loaded model
    """
    settings = get_settings()
    path = Path(model_path) if model_path is not None else settings.embedding_model_path
    cache_key = f"{path}:{use_fp16}:{max_length}"

    if cache_key not in _PROVIDER_CACHE:
        _PROVIDER_CACHE[cache_key] = BgeM3EmbeddingProvider(
            model_path=path,
            use_fp16=use_fp16,
            max_length=max_length,
        )

    return _PROVIDER_CACHE[cache_key]


def clear_provider_cache() -> None:
    """Clear provider cache (for testing or to reload model)."""
    _PROVIDER_CACHE.clear()
