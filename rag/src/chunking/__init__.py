"""切块模块的对外入口：按记录类型分发到具体策略。"""

from __future__ import annotations

from collections.abc import Sequence

from contracts import Chunk, ExpRecord, KnowledgeDoc

from chunking.common import embed_text
from chunking.exp import chunk_record
from chunking.knowledge import chunk_knowledge_doc


def chunk_records(
    records: Sequence[ExpRecord | KnowledgeDoc],
) -> list[Chunk]:
    """按输入类型分发；未知类型直接报错，不做默认猜测。"""

    chunks: list[Chunk] = []
    for record in records:
        if isinstance(record, ExpRecord):
            chunks.extend(chunk_record(record))
        elif isinstance(record, KnowledgeDoc):
            chunks.extend(chunk_knowledge_doc(record))
        else:
            raise TypeError(f"unsupported record type: {type(record)!r}")
    return chunks


__all__ = ["chunk_records", "embed_text"]
