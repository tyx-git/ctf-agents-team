"""把已校验的 exp 记录转换为可索引 chunk。

本模块只保留 exp 的切分策略：1 个 record 摘要 + 每条成功经验 1 个
access + 每条失败尝试 1 个 fail。Chunk 的通用构造与哈希在 common.py。
"""

from __future__ import annotations

import json

from chunking.common import build_chunk, embed_text
from contracts import Chunk, ExpRecord
from ids import exp_chunk_id
from tagging import technique_tags


def _context_header(record: ExpRecord) -> str:
    """生成块共享的检索上下文，也是引用时的可读定位信息。"""

    return (
        f"分类: {record.challenge} | 题目: {record.name} | "
        f"技术链: {record.technique}"
    )


def _record_content(record: ExpRecord) -> str:
    """紧凑摘要：状态、条目数量和参数快照；标签只作为元数据。"""

    lines = [f"状态: {record.status}"]
    lines.append(f"成功经验: {len(record.experience)} 条")
    lines.append(f"失败方向: {len(record.failed_attempts)} 条")
    if record.artifacts:
        # artifacts 用规范化 JSON，保证同一内容不受键顺序或空白影响。
        artifacts = json.dumps(
            record.artifacts,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        lines.append(f"参数快照: {artifacts}")
    return "\n".join(lines)


def _fail_content(approach: str, why_failed: str, lesson: str) -> str:
    """把失败尝试的三个字段展开成可检索文本。"""

    return "\n".join(
        [
            f"尝试: {approach}",
            f"失败原因: {why_failed}",
            f"教训: {lesson}",
        ]
    )


def chunk_record(record: ExpRecord) -> list[Chunk]:
    """一条记录产出 1 个 record 摘要块、每条经验一个 access 块、每条失败尝试一个 fail 块。"""

    tags = technique_tags(record.technique)
    context_header = _context_header(record)

    # record 块只放摘要，正文由 access/fail 块承担，避免同一段文字在多个块里重复。
    chunks = [
        build_chunk(
            chunk_id=exp_chunk_id(record.record_id, "record", -1),
            record_id=record.record_id,
            source_type="exp",
            source_path=record.source_path,
            source_line=record.source_line,
            challenge=record.challenge,
            name=record.name,
            technique=record.technique,
            status=record.status,
            categories=[record.challenge.lower()],
            tags=tags,
            kind="record",
            evidence_role="summary",
            item_index=-1,
            part_index=0,
            content=_record_content(record),
            context_header=context_header,
            record_hash=record.record_hash,
        )
    ]

    # 每条成功经验独立成块，检索命中后可以直接引用这一条。
    for index, experience in enumerate(record.experience):
        chunks.append(
            build_chunk(
                chunk_id=exp_chunk_id(record.record_id, "access", index),
                record_id=record.record_id,
                source_type="exp",
                source_path=record.source_path,
                source_line=record.source_line,
                challenge=record.challenge,
                name=record.name,
                technique=record.technique,
                status=record.status,
                categories=[record.challenge.lower()],
                tags=tags,
                kind="access",
                evidence_role="positive",
                item_index=index,
                part_index=0,
                content=f"成功经验: {experience}",
                context_header=context_header,
                record_hash=record.record_hash,
            )
        )

    # 每条失败尝试独立成块，并标记 negative，避免被当成成功路径。
    for index, failure in enumerate(record.failed_attempts):
        chunks.append(
            build_chunk(
                chunk_id=exp_chunk_id(record.record_id, "fail", index),
                record_id=record.record_id,
                source_type="exp",
                source_path=record.source_path,
                source_line=record.source_line,
                challenge=record.challenge,
                name=record.name,
                technique=record.technique,
                status=record.status,
                categories=[record.challenge.lower()],
                tags=tags,
                kind="fail",
                evidence_role="negative",
                item_index=index,
                part_index=0,
                content=_fail_content(
                    failure.approach, failure.why_failed, failure.lesson
                ),
                context_header=context_header,
                record_hash=record.record_hash,
                approach=failure.approach,
                why_failed=failure.why_failed,
                lesson=failure.lesson,
            )
        )

    return chunks


def chunk_exp_records(records: list[ExpRecord]) -> list[Chunk]:
    """批量切块，输出顺序与输入记录顺序一致。"""

    chunks: list[Chunk] = []
    for record in records:
        chunks.extend(chunk_record(record))
    return chunks
