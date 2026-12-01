"""exp 与 knowledge 切块共用的 Chunk 构造、哈希和 token 估算。

这里只接收已经确定的字段，不依赖 ExpRecord/KnowledgeDoc；
具体来源的切块策略仍留在 ``chunking/exp.py`` 和 ``chunking/knowledge.py``。
"""

from __future__ import annotations

import hashlib
import re

from contracts import (
    CHUNK_SCHEMA_VERSION,
    CHUNKER_VERSION,
    Chunk,
    ChunkKind,
    EvidenceRole,
    SourceType,
)
from tagging import TAG_TAXONOMY_VERSION

# 近似 token 计数：英文词、单个 CJK 字符、其他非空白符号各算 1；只用于切块预算。
_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_]+|[一-鿿]|[^\s]")


def compose_embed_text(context_header: str, content: str) -> str:
    """header 与正文用换行分隔，让模型能区分上下文和证据。"""

    return f"{context_header}\n{content}"


def sha256(value: str) -> str:
    """对 UTF-8 文本计算 sha256。"""

    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def count_tokens(value: str) -> int:
    """按正则估算 token 数，用于切块预算而不是模型计费。"""

    return len(_TOKEN_PATTERN.findall(value))


def build_chunk(
    *,
    chunk_id: str,
    record_id: str,
    source_type: SourceType,
    source_path: str,
    source_line: int,
    challenge: str,
    name: str,
    technique: str,
    status: str,
    categories: list[str],
    tags: list[str],
    kind: ChunkKind,
    evidence_role: EvidenceRole,
    item_index: int,
    part_index: int,
    content: str,
    context_header: str,
    record_hash: str,
    approach: str = "",
    why_failed: str = "",
    lesson: str = "",
) -> Chunk:
    """填充来源、角色、哈希与版本，构造单个 Chunk。"""

    text = compose_embed_text(context_header, content)
    # 绑定实际送去 embedding 的文本与切块身份：只改 header/content 或切块规则都会变。
    # chunk_id 不参与 hash，重命名 chunk 不应触发重新向量化。
    chunk_hash = sha256(
        f"{text}\n{kind}:{item_index}:{part_index}:{CHUNKER_VERSION}:"
        f"{TAG_TAXONOMY_VERSION}:{','.join(tags)}"
    )

    return Chunk(
        chunk_id=chunk_id,
        record_id=record_id,
        source_type=source_type,
        source_path=source_path,
        source_line=source_line,
        challenge=challenge,
        name=name,
        technique=technique,
        status=status,
        categories=categories,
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
        token_count=count_tokens(text),
        content_hash=sha256(content),
        chunk_hash=chunk_hash,
        record_hash=record_hash,
        chunker_version=CHUNKER_VERSION,
        schema_version=CHUNK_SCHEMA_VERSION,
    )


def embed_text(chunk: Chunk) -> str:
    """向量化输入：公共 header + 块正文。"""

    return compose_embed_text(chunk.context_header, chunk.content)
