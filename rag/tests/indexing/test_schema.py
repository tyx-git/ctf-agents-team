"""索引 schema 与 Chunk -> row 映射测试。"""

from __future__ import annotations

import pyarrow as pa

from chunking.common import build_chunk
from indexing.schema import CHUNK_COLUMNS, chunk_schema, chunk_to_row


def _sample_chunk():
    return build_chunk(
        chunk_id="exp:pwn:demo:access-0",
        record_id="exp:pwn:demo",
        source_type="exp",
        source_path="exp/pwn/pwn.jsonl",
        source_line=1,
        challenge="Pwn",
        name="Demo",
        technique="ret2libc + leak",
        status="solved",
        categories=["pwn"],
        tags=["prim.ret2libc", "prim.leak"],
        kind="access",
        evidence_role="positive",
        item_index=0,
        part_index=0,
        content="先泄露 libc，再调用 system。",
        context_header="分类: Pwn | 题目: Demo | 技术链: ret2libc + leak",
        record_hash="a" * 64,
    )


def test_schema_has_fixed_vector_and_expected_columns() -> None:
    schema = chunk_schema(8)

    assert schema.names == list(CHUNK_COLUMNS)
    vector = schema.field("vector")
    assert pa.types.is_fixed_size_list(vector.type)
    assert vector.type.list_size == 8
    assert schema.field("chunk_id").type == pa.string()


def test_chunk_to_row_keeps_metadata_and_vector() -> None:
    chunk = _sample_chunk()
    row = chunk_to_row(chunk, [0.1, 0.2, 0.3, 0.4])

    assert row["chunk_id"] == chunk.chunk_id
    assert row["record_id"] == chunk.record_id
    assert row["source_path"] == "exp/pwn/pwn.jsonl"
    assert row["categories"] == ["pwn"]
    assert row["tags"] == ["prim.ret2libc", "prim.leak"]
    assert row["vector"] == [0.1, 0.2, 0.3, 0.4]
    assert row["content_hash"] == chunk.content_hash
    assert row["chunk_hash"] == chunk.chunk_hash
