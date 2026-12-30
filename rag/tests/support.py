"""测试专用的确定性 embedding provider。

它不属于生产代码：production 只有 bge-m3 一个实现。放在 ``tests/support.py``
是为了让 build/retrieval 单测不必加载 2GB 模型，也不再保留 ``src/embeddings/fake.py``。
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Sequence
from pathlib import Path

from indexing.build import build_index


class StubEmbeddingProvider:
    """按文本 sha256 派生固定维度向量；同文本同向量。"""

    name = "stub"
    model = "sha256-bag"

    def __init__(self, dim: int = 16, *, normalize: bool = True) -> None:
        self.dim = dim
        self.normalize = normalize

    def fingerprint(self) -> str:
        raw = f"{self.name}:{self.model}:{self.dim}:{self.normalize}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def encode(self, texts: Sequence[str], *, batch_size: int = 32) -> list[list[float]]:
        del batch_size
        return [self._encode_one(text) for text in texts]

    def _encode_one(self, text: str) -> list[float]:
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        raw = bytearray()
        counter = 0
        while len(raw) < self.dim * 4:
            raw.extend(hashlib.sha256(digest + counter.to_bytes(4, "big")).digest())
            counter += 1

        values = [
            int.from_bytes(raw[index * 4 : index * 4 + 4], "big") / 2**32 * 2.0 - 1.0
            for index in range(self.dim)
        ]
        if self.normalize:
            norm = math.sqrt(sum(value * value for value in values))
            if norm == 0:
                values[0] = 1.0
            else:
                values = [value / norm for value in values]
        return values


_TINY_EXP = (
    '{"challenge":"Pwn","name":"Demo ROP",'
    '"technique":"ret2libc + 格式化字符串",'
    '"status":"solved",'
    '"experience":["ret2libc 先泄露 libc 地址。","格式化字符串可以覆写 GOT。"],'
    '"failed_attempts":[{"approach":"直接覆盖返回地址",'
    '"why_failed":"没有泄露 libc 基址","lesson":"先泄露再覆盖"}],'
    '"artifacts":{"offset":64}}\n'
)

_TINY_KNOWLEDGE = """---
title: Demo Doc
categories:
  - web
topics:
  - JWT
signals:
  - jwt
load_when: 测试用
---
# Demo Doc

## JWT 算法混淆

先看 `alg` 字段，再尝试 `none`；必要时伪造 `kid`。
"""


def build_tiny_index(
    root: Path,
    *,
    dim: int = 8,
    create_fts: bool = True,
    created_at: str | None = "2026-12-05T00:00:00+00:00",
) -> tuple[Path, Path, StubEmbeddingProvider]:
    """建一个带 FTS 的临时索引，供 retrieval 测试复用。"""

    exp_dir = root / "exp"
    (exp_dir / "pwn").mkdir(parents=True)
    (exp_dir / "pwn" / "pwn.jsonl").write_text(_TINY_EXP, encoding="utf-8")

    knowledge_dir = root / "knowledge"
    knowledge_dir.mkdir()
    (knowledge_dir / "demo.md").write_text(_TINY_KNOWLEDGE, encoding="utf-8")

    index_dir = root / "data" / "lancedb"
    manifest_path = root / "data" / "index_manifest.json"
    provider = StubEmbeddingProvider(dim=dim)
    build_index(
        exp_dir=exp_dir,
        knowledge_dir=knowledge_dir,
        index_dir=index_dir,
        manifest_path=manifest_path,
        provider=provider,
        created_at=created_at,
        create_fts=create_fts,
    )
    return index_dir, manifest_path, provider