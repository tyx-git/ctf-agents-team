"""测试专用的确定性 embedding provider。

它不属于生产代码：production 只有 bge-m3 一个实现。放在 ``tests/support.py``
是为了让 build/retrieval 单测不必加载 2GB 模型，也不再保留 ``src/embeddings/fake.py``。
"""

from __future__ import annotations

import hashlib
import math
from typing import Sequence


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