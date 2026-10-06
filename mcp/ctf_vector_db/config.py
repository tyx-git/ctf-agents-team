"""Configuration defaults for ctf-vector-db."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PACKAGE_ROOT.parent


@dataclass(frozen=True)
class Settings:
    exp_dir: Path
    index_dir: Path
    manifest_path: Path
    embedding_model_path: Path
    embedding_model_name: str
    chunker_version: int


def get_settings() -> Settings:
    """Load settings from environment variables with local defaults."""

    exp_dir = Path(os.environ.get("CTF_VECTOR_EXP_DIR", REPO_ROOT / "exp"))
    index_dir = Path(os.environ.get("CTF_VECTOR_INDEX_DIR", PACKAGE_ROOT / "data" / "lancedb"))
    manifest_path = Path(
        os.environ.get("CTF_VECTOR_MANIFEST_PATH", PACKAGE_ROOT / "data" / "index_manifest.json")
    )
    embedding_model_path = Path(
        os.environ.get("CTF_VECTOR_EMBEDDING_MODEL_PATH", PACKAGE_ROOT / "embedding_model" / "bge-m3")
    )
    embedding_model_name = os.environ.get("CTF_VECTOR_EMBEDDING_MODEL_NAME", "BAAI/bge-m3")
    chunker_version = int(os.environ.get("CTF_VECTOR_CHUNKER_VERSION", "1"))

    return Settings(
        exp_dir=exp_dir,
        index_dir=index_dir,
        manifest_path=manifest_path,
        embedding_model_path=embedding_model_path,
        embedding_model_name=embedding_model_name,
        chunker_version=chunker_version,
    )
