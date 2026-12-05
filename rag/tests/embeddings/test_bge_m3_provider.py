"""真实 bge-m3 ONNX provider 的测试。

模型目录是 ``rag/bge-m3``，约 2.2GB，测试里只加载一次；没有模型时跳过。
"""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from embeddings.bge_m3 import BgeM3EmbeddingProvider

MODEL_DIR = Path(__file__).resolve().parents[2] / "bge-m3"


@pytest.fixture(scope="module")
def provider() -> BgeM3EmbeddingProvider:
    if not (MODEL_DIR / "onnx" / "model.onnx").is_file():
        pytest.skip("bge-m3 ONNX model is not present")
    return BgeM3EmbeddingProvider(MODEL_DIR, max_length=512, threads=4)


def test_encodes_1024_normalized_vectors(provider: BgeM3EmbeddingProvider) -> None:
    vectors = provider.encode(["ret2libc 泄露 libc 基址", "Docker 容器逃逸"])

    assert len(vectors) == 2
    assert all(len(vector) == 1024 for vector in vectors)
    for vector in vectors:
        norm = math.sqrt(sum(value * value for value in vector))
        assert math.isclose(norm, 1.0, rel_tol=1e-5)


def test_same_text_is_stable(provider: BgeM3EmbeddingProvider) -> None:
    first = provider.encode(["canary leak then ret2libc"])[0]
    second = provider.encode(["canary leak then ret2libc"])[0]

    assert first == second


def test_near_text_scores_higher_than_unrelated(provider: BgeM3EmbeddingProvider) -> None:
    def cosine(left: list[float], right: list[float]) -> float:
        return sum(a * b for a, b in zip(left, right))

    query, near, far = provider.encode(
        [
            "格式化字符串泄露 GOT 后覆写",
            "格式化字符串任意写 GOT 劫持",
            "Docker 容器逃逸挂载宿主机根目录",
        ]
    )
    assert cosine(query, near) > cosine(query, far)


def test_fingerprint_binds_model_files(provider: BgeM3EmbeddingProvider) -> None:
    fingerprint = provider.fingerprint()

    assert len(fingerprint) == 64
    assert fingerprint == provider.fingerprint()


def test_missing_model_file_fails(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="bge-m3"):
        BgeM3EmbeddingProvider(tmp_path)