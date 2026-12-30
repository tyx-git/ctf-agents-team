"""LanceDB 表的 Arrow schema 与 Chunk -> row 映射。"""

from __future__ import annotations

from collections.abc import Sequence

import pyarrow as pa
from contracts import Chunk

# 表字段顺序固定，便于测试和后续按列读取；vector 追加在最后。
CHUNK_COLUMNS = (
    "chunk_id",
    "record_id",
    "source_type",
    "source_path",
    "source_line",
    "challenge",
    "name",
    "technique",
    "status",
    "categories",
    "tags",
    "kind",
    "evidence_role",
    "item_index",
    "part_index",
    "content",
    "context_header",
    "approach",
    "why_failed",
    "lesson",
    "token_count",
    "content_hash",
    "chunk_hash",
    "record_hash",
    "chunker_version",
    "schema_version",
    "vector",
)


def chunk_schema(dim: int) -> pa.Schema:
    """生成与 embedding 维度绑定的 chunk 表 schema。"""

    if dim <= 0:
        raise ValueError("dim must be positive")
    return pa.schema(
        [
            pa.field("chunk_id", pa.string()),
            pa.field("record_id", pa.string()),
            pa.field("source_type", pa.string()),
            pa.field("source_path", pa.string()),
            pa.field("source_line", pa.int32()),
            pa.field("challenge", pa.string()),
            pa.field("name", pa.string()),
            pa.field("technique", pa.string()),
            pa.field("status", pa.string()),
            pa.field("categories", pa.list_(pa.string())),
            pa.field("tags", pa.list_(pa.string())),
            pa.field("kind", pa.string()),
            pa.field("evidence_role", pa.string()),
            pa.field("item_index", pa.int32()),
            pa.field("part_index", pa.int32()),
            pa.field("content", pa.string()),
            pa.field("context_header", pa.string()),
            pa.field("approach", pa.string()),
            pa.field("why_failed", pa.string()),
            pa.field("lesson", pa.string()),
            pa.field("token_count", pa.int32()),
            pa.field("content_hash", pa.string()),
            pa.field("chunk_hash", pa.string()),
            pa.field("record_hash", pa.string()),
            pa.field("chunker_version", pa.string()),
            pa.field("schema_version", pa.int32()),
            pa.field("vector", pa.list_(pa.float32(), dim)),
        ]
    )


def chunk_metadata(chunk: Chunk) -> dict[str, object]:
    """Chunk 的全部非向量列。

    增量 diff 只需要比对元数据（向量单独复用或重算），所以把这部分拆出来，
    让调用方不必为了比对元数据而构造一个 1024 维向量。
    """

    return {
        "chunk_id": chunk.chunk_id,
        "record_id": chunk.record_id,
        "source_type": chunk.source_type,
        "source_path": chunk.source_path,
        "source_line": chunk.source_line,
        "challenge": chunk.challenge,
        "name": chunk.name,
        "technique": chunk.technique,
        "status": chunk.status,
        "categories": list(chunk.categories),
        "tags": list(chunk.tags),
        "kind": chunk.kind,
        "evidence_role": chunk.evidence_role,
        "item_index": chunk.item_index,
        "part_index": chunk.part_index,
        "content": chunk.content,
        "context_header": chunk.context_header,
        "approach": chunk.approach,
        "why_failed": chunk.why_failed,
        "lesson": chunk.lesson,
        "token_count": chunk.token_count,
        "content_hash": chunk.content_hash,
        "chunk_hash": chunk.chunk_hash,
        "record_hash": chunk.record_hash,
        "chunker_version": chunk.chunker_version,
        "schema_version": chunk.schema_version,
    }


def chunk_to_row(chunk: Chunk, vector: Sequence[float]) -> dict[str, object]:
    """把 Chunk 与向量展开成 LanceDB 行。"""

    row = chunk_metadata(chunk)
    row["vector"] = [float(value) for value in vector]
    return row
