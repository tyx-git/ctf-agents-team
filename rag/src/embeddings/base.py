"""Embedding provider 协议。

索引层只依赖这个协议，不关心具体模型是本地 bge-m3、远程 API 还是测试用
的确定性向量。真实模型接入放在 ``embeddings/`` 下，build 通过注入拿到实例。
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol


class EmbeddingProvider(Protocol):
    """把一批文本编码成等长向量。"""

    name: str  # provider 名称，写入 manifest
    model: str  # 模型名/标识，写入 manifest
    dim: int  # 向量维度；索引 schema 按它生成
    normalize: bool  # 是否已做 L2 归一化

    def encode(self, texts: Sequence[str], *, batch_size: int = 32) -> list[list[float]]:
        """返回与 ``texts`` 等长的向量列表。"""

    def fingerprint(self) -> str:
        """模型/配置指纹，用于判断旧索引能否复用。"""
