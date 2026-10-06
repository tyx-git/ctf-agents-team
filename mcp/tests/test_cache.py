"""Test embedding provider cache."""

from __future__ import annotations

from pathlib import Path

import pytest

from ctf_vector_db.cache import clear_provider_cache, get_cached_provider
from ctf_vector_db.embeddings import BgeM3EmbeddingProvider


def test_cached_provider_reuse(tmp_path: Path) -> None:
    """Cached provider returns same instance on repeated calls."""
    clear_provider_cache()
    model_dir = tmp_path / "bge-m3"
    model_dir.mkdir()
    (model_dir / "config.json").write_text("{}")

    provider1 = get_cached_provider(model_path=model_dir)
    provider2 = get_cached_provider(model_path=model_dir)

    assert provider1 is provider2


def test_cached_provider_different_paths(tmp_path: Path) -> None:
    """Different model paths get different cached instances."""
    clear_provider_cache()
    dir1 = tmp_path / "model1"
    dir2 = tmp_path / "model2"
    dir1.mkdir()
    dir2.mkdir()
    (dir1 / "config.json").write_text("{}")
    (dir2 / "config.json").write_text("{}")

    provider1 = get_cached_provider(model_path=dir1)
    provider2 = get_cached_provider(model_path=dir2)

    assert provider1 is not provider2


def test_cached_provider_different_params(tmp_path: Path) -> None:
    """Different parameters create separate cache entries."""
    clear_provider_cache()
    model_dir = tmp_path / "bge-m3"
    model_dir.mkdir()
    (model_dir / "config.json").write_text("{}")

    provider1 = get_cached_provider(model_path=model_dir, use_fp16=True, max_length=8192)
    provider2 = get_cached_provider(model_path=model_dir, use_fp16=False, max_length=8192)

    assert provider1 is not provider2


def test_clear_cache(tmp_path: Path) -> None:
    """Clearing cache forces new provider creation."""
    clear_provider_cache()
    model_dir = tmp_path / "bge-m3"
    model_dir.mkdir()
    (model_dir / "config.json").write_text("{}")

    provider1 = get_cached_provider(model_path=model_dir)
    clear_provider_cache()
    provider2 = get_cached_provider(model_path=model_dir)

    assert provider1 is not provider2


def test_cached_provider_lazy_load(tmp_path: Path) -> None:
    """Provider is cached before model load (lazy initialization)."""
    clear_provider_cache()
    model_dir = tmp_path / "bge-m3"
    model_dir.mkdir()
    (model_dir / "config.json").write_text("{}")

    provider = get_cached_provider(model_path=model_dir)

    # Model should not be loaded yet
    assert provider._model is None

    # After clearing and getting again, should return same instance
    provider2 = get_cached_provider(model_path=model_dir)
    assert provider is provider2
