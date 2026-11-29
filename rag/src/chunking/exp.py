"""Convert validated exp records into index-ready chunks."""

from __future__ import annotations

import hashlib
import json
import re

from contracts import (
    CHUNK_SCHEMA_VERSION,
    CHUNKER_VERSION,
    Chunk,
    ChunkKind,
    EvidenceRole,
    ExpRecord,
)
from ids import exp_chunk_id

_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_]+|[一-鿿]|[^\s]")


def chunk_records(records: list[ExpRecord]) -> list[Chunk]:
    chunks: list[Chunk] = []
    for record in records:
        chunks.extend(chunk_record(record))
    return chunks


def chunk_record(record: ExpRecord) -> list[Chunk]:
    tags = technique_tags(record.technique)
    context_header = _context_header(record)

    chunks = [
        _build_chunk(
            record,
            chunk_id=exp_chunk_id(record.record_id, "record", -1),
            kind="record",
            evidence_role="summary",
            item_index=-1,
            content=_record_content(record, tags),
            context_header=context_header,
            tags=tags,
        )
    ]

    for index, experience in enumerate(record.experience):
        chunks.append(
            _build_chunk(
                record,
                chunk_id=exp_chunk_id(record.record_id, "access", index),
                kind="access",
                evidence_role="positive",
                item_index=index,
                content=f"成功经验: {experience}",
                context_header=context_header,
                tags=tags,
            )
        )

    for index, failure in enumerate(record.failed_attempts):
        chunks.append(
            _build_chunk(
                record,
                chunk_id=exp_chunk_id(record.record_id, "fail", index),
                kind="fail",
                evidence_role="negative",
                item_index=index,
                content=_fail_content(
                    failure.approach, failure.why_failed, failure.lesson
                ),
                context_header=context_header,
                tags=tags,
                approach=failure.approach,
                why_failed=failure.why_failed,
                lesson=failure.lesson,
            )
        )

    return chunks


def embed_text(chunk: Chunk) -> str:
    return _compose_embed_text(chunk.context_header, chunk.content)


def technique_tags(technique: str) -> list[str]:
    tags: list[str] = []
    for part in technique.split(" + "):
        tag = re.sub(r"\s+", " ", part.strip().lower())
        if tag:
            tags.append(tag)
    return tags


def _build_chunk(
    record: ExpRecord,
    *,
    chunk_id: str,
    kind: ChunkKind,
    evidence_role: EvidenceRole,
    item_index: int,
    content: str,
    context_header: str,
    tags: list[str],
    approach: str = "",
    why_failed: str = "",
    lesson: str = "",
    part_index: int = 0,
) -> Chunk:
    text = _compose_embed_text(context_header, content)
    chunk_hash = _sha256(
        f"{text}\n{kind}:{item_index}:{part_index}:{CHUNKER_VERSION}"
    )

    return Chunk(
        chunk_id=chunk_id,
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
        kind=kind,
        evidence_role=evidence_role,
        item_index=item_index,
        part_index=part_index,
        content=content,
        context_header=context_header,
        approach=approach,
        why_failed=why_failed,
        lesson=lesson,
        token_count=len(_TOKEN_PATTERN.findall(text)),
        content_hash=_sha256(content),
        chunk_hash=chunk_hash,
        record_hash=record.record_hash,
        chunker_version=CHUNKER_VERSION,
        schema_version=CHUNK_SCHEMA_VERSION,
    )


def _context_header(record: ExpRecord) -> str:
    return (
        f"分类: {record.challenge} | 题目: {record.name} | "
        f"技术链: {record.technique}"
    )


def _record_content(record: ExpRecord, tags: list[str]) -> str:
    lines = [f"状态: {record.status}"]
    if tags:
        lines.append(f"标签: {', '.join(tags)}")
    lines.append(f"成功经验: {len(record.experience)} 条")
    lines.append(f"失败方向: {len(record.failed_attempts)} 条")
    if record.artifacts:
        artifacts = json.dumps(
            record.artifacts,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        lines.append(f"参数快照: {artifacts}")
    return "\n".join(lines)


def _fail_content(approach: str, why_failed: str, lesson: str) -> str:
    return "\n".join(
        [
            f"尝试: {approach}",
            f"失败原因: {why_failed}",
            f"教训: {lesson}",
        ]
    )


def _compose_embed_text(context_header: str, content: str) -> str:
    return f"{context_header}\n{content}"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
