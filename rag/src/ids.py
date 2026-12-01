"""exp记录及其chunk的稳定标识。"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from pathlib import Path

_SLUG_SEPARATOR = re.compile(r"[^a-z0-9一-鿿]+")

def slugify(value: str) -> str:
    """复刻现有ID规则：保留CJK, 转小写, 用连字符连接。"""

    # NFKD 拆开兼容字符，lower 统一大小写；非字母数字/CJK 的连续段折叠成一个连字符。
    normalized = unicodedata.normalize("NFKD", value).lower()
    slug = _SLUG_SEPARATOR.sub("-", normalized).strip("-")
    # 全是符号时没有可读片段，退回内容 sha1 前缀，保证 ID 仍然稳定。
    return slug or hashlib.sha1(value.encode("utf-8")).hexdigest()[:12]


def exp_record_id(challenge: str, name: str) -> str:
    """由challenge与题名生成稳定record_id: 改名视为一条新记录。"""
    return f"exp:{challenge.lower()}:{slugify(name)}"


def exp_chunk_id(record_id: str, kind: str, index: int) -> str:
    """record块复用record_id, 其余块追加kind-index后缀以保持唯一。"""
    if kind == "record":
        return record_id
    return f"{record_id}:{kind}-{index}"


def knowledge_record_id(source_path: str) -> str:
    """由 Markdown 文件名生成文档级 ID；一篇文章一个 ID。"""
    return f"knowledge:{slugify(Path(source_path).stem)}"


def knowledge_chunk_id(
    record_id: str, section_key: str, part_index: int | None = None
) -> str:
    """章节块 ID；拆分章节时追加 part 后缀，未拆时保持短格式。"""
    section_id = f"{record_id}:section-{slugify(section_key)}"
    if part_index is None:
        return section_id
    return f"{section_id}:part-{part_index}"
