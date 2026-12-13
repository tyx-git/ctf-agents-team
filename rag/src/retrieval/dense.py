"""基于 LanceDB 的 dense 检索。

只做向量召回与元数据过滤；融合、重排、阈值属于后续阶段。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

import lancedb

from embeddings.base import EmbeddingProvider
from indexing.manifest import load_manifest

# 允许出现在 where 里的字段；其余字段拒绝，避免拼出任意 SQL 片段。
_ALLOWED_FILTERS = frozenset({"source_type", "challenge", "status", "kind"})


@dataclass(frozen=True)
class RetrievedChunk:
    """一条 chunk 级检索结果；score 由具体检索器定义。"""

    chunk_id: str
    record_id: str
    score: float
    source_type: str
    source_path: str
    source_line: int
    kind: str
    evidence_role: str
    name: str
    content: str
    technique: str = ""
    status: str = ""
    tags: tuple[str, ...] = ()


class IndexMismatchError(RuntimeError):
    """索引维度/manifest 与当前 provider 不一致。"""


def _quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _filter_values(key: str, value: str | Sequence[str]) -> list[str]:
    """把一个 filter 的取值规范成非空、去重、有序的字符串列表。"""

    raw = [value] if isinstance(value, str) else list(value)
    if not raw:
        raise ValueError(f"filter {key} 不能是空序列")
    values: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item:
            raise ValueError(f"filter {key} 的每个值都必须是非空字符串")
        if item not in values:
            values.append(item)
    return sorted(values)


def build_where(filters: Mapping[str, str | Sequence[str]] | None) -> str:
    """把受控 filter 拼成 LanceDB where 子句。

    单值生成 ``key = 'value'``；多值生成 ``key IN ('a','b')``，供 challenge
    别名（exp 的 ``Web`` 与 knowledge 的 ``web``）共用一条过滤条件。
    """

    if not filters:
        return ""
    unknown = set(filters) - _ALLOWED_FILTERS
    if unknown:
        raise ValueError(
            f"不支持的 filter: {sorted(unknown)}；允许 {sorted(_ALLOWED_FILTERS)}"
        )
    clauses = []
    for key in sorted(filters):
        values = _filter_values(key, filters[key])
        if len(values) == 1:
            clauses.append(f"{key} = {_quote(values[0])}")
        else:
            joined = ", ".join(_quote(value) for value in values)
            clauses.append(f"{key} IN ({joined})")
    return " and ".join(clauses)


class DenseRetriever:
    """打开一个已构建的 chunk 表并按向量检索。"""

    def __init__(
        self,
        index_dir: str | Path,
        manifest_path: str | Path,
        provider: EmbeddingProvider,
        *,
        table_name: str = "chunks",
    ) -> None:
        self.index_dir = Path(index_dir)
        self.manifest = load_manifest(manifest_path)
        self.provider = provider
        self.table_name = table_name

        if self.manifest.embedding.dim != provider.dim:
            raise IndexMismatchError(
                f"manifest 维度 {self.manifest.embedding.dim} 与 provider.dim {provider.dim} 不一致"
            )
        if self.manifest.embedding.fingerprint != provider.fingerprint():
            raise IndexMismatchError("manifest embedding 指纹与当前 provider 不一致")
        if self.manifest.table != table_name:
            raise IndexMismatchError(
                f"manifest 表名 {self.manifest.table!r} 与请求的 {table_name!r} 不一致"
            )

        db = lancedb.connect(str(self.index_dir))
        if not db.table_exists([table_name]):
            raise IndexMismatchError(f"索引表不存在: {self.index_dir / table_name}")
        self._db = db
        self._closed = False
        self._table = db.open_table(table_name)
        vector_dim = self._table.schema.field("vector").type.list_size
        if vector_dim != provider.dim:
            raise IndexMismatchError(
                f"表 vector 维度 {vector_dim} 与 provider.dim {provider.dim} 不一致"
            )
        expected_rows = int(self.manifest.counts.get("chunk_count", -1))
        actual_rows = self._table.count_rows()
        if expected_rows != actual_rows:
            raise IndexMismatchError(
                f"manifest chunk_count {expected_rows} 与表行数 {actual_rows} 不一致"
            )

    def close(self) -> None:
        """释放 LanceDB 连接；增量更新替换索引目录前必须调用（Windows 句柄）。"""

        if self._closed:
            return
        self._closed = True
        close = getattr(self._db, "close", None)
        if close is not None:
            close()

    def search(
        self,
        query: str,
        *,
        limit: int = 50,
        filters: Mapping[str, str | Sequence[str]] | None = None,
    ) -> list[RetrievedChunk]:
        if limit <= 0:
            raise ValueError("limit must be positive")
        vector = self.provider.encode([query], batch_size=1)[0]
        where = build_where(filters)
        # 表里存的是归一化向量；显式指定 cosine，避免默认 l2 让 1-distance 失去相似度语义。
        builder = self._table.search(vector).metric("cosine")
        if where:
            builder = builder.where(where)
        rows = builder.limit(limit).to_list()

        results: list[RetrievedChunk] = []
        for row in rows:
            distance = float(row["_distance"])
            results.append(
                RetrievedChunk(
                    chunk_id=row["chunk_id"],
                    record_id=row["record_id"],
                    score=1.0 - distance,
                    source_type=row["source_type"],
                    source_path=row["source_path"],
                    source_line=int(row["source_line"]),
                    kind=row["kind"],
                    evidence_role=row["evidence_role"],
                    name=row["name"],
                    content=row["content"],
                    technique=row.get("technique", ""),
                    status=row.get("status", ""),
                    tags=tuple(row.get("tags", ())),
                )
            )
        return results

    def search_records(
        self,
        query: str,
        *,
        limit: int = 10,
        filters: Mapping[str, str | Sequence[str]] | None = None,
        candidate_limit: int = 200,
    ) -> list[dict[str, object]]:
        """按 record 聚合：每个 record 取最高分 chunk，再排序取 top-limit。"""

        chunks = self.search(query, limit=candidate_limit, filters=filters)
        best: dict[str, RetrievedChunk] = {}
        for chunk in chunks:
            current = best.get(chunk.record_id)
            if current is None or (chunk.score, chunk.chunk_id) > (
                current.score,
                current.chunk_id,
            ):
                best[chunk.record_id] = chunk

        ordered = sorted(best.values(), key=lambda item: (-item.score, item.record_id))
        return [
            {
                "record_id": item.record_id,
                "score": item.score,
                "chunk_id": item.chunk_id,
                "source_type": item.source_type,
                "source_path": item.source_path,
                "source_line": item.source_line,
                "kind": item.kind,
                "evidence_role": item.evidence_role,
                "name": item.name,
            }
            for item in ordered[:limit]
        ]