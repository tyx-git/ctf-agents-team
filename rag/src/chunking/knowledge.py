"""把 KnowledgeDoc 按 H2/H3 章节切成可索引 chunk。

H2 是基本章节；H2 超过 token 上限时先按 H3 拆，仍超限再按空行段落拆。
代码块、表格和连续列表在段落切分时保持完整，不按行硬切。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from chunking.common import build_chunk, count_tokens
from contracts import Chunk, KnowledgeDoc
from ids import knowledge_chunk_id, slugify

MAX_TOKENS = 800
MIN_TOKENS = 120
OVERLAP_TOKENS = 60

_FENCE_RE = re.compile(r"^(```+|~~~+)")
_HEADING_RE = re.compile(r"^(#{1,3})\s+(.*?)\s*$")
_TRAILING_HASHES = re.compile(r"\s+#+\s*$")


@dataclass(frozen=True)
class _Heading:
    """正文中的标题位置；index 是 body 内 0-based 行下标。"""

    level: int
    text: str
    index: int
    line: int


def chunk_knowledge_doc(doc: KnowledgeDoc) -> list[Chunk]:
    """一篇文档按章节产出 chunk；空章节不产出。"""

    lines = doc.body.splitlines(keepends=True)
    headings = _scan_headings(lines, doc.body_start_line)
    h2s = [heading for heading in headings if heading.level == 2]
    if not h2s:
        content = _clean(doc.body)
        if not content:
            return []
        key = _unique_key(doc.title, set())
        return [_make_chunk(doc, content, doc.body_start_line, [doc.title], key, None)]

    chunks: list[Chunk] = []
    used_keys: set[str] = set()

    for position, h2 in enumerate(h2s):
        end = h2s[position + 1].index if position + 1 < len(h2s) else len(lines)
        body = "".join(lines[h2.index + 1 : end])
        if not body.strip():
            continue

        h2_key = _unique_key(h2.text, used_keys)
        if count_tokens(body) <= MAX_TOKENS:
            content = _clean(body)
            if content:
                chunks.append(
                    _make_chunk(doc, content, h2.line, [h2.text], h2_key, None)
                )
            continue

        h3s = [
            heading
            for heading in headings
            if heading.level == 3 and h2.index < heading.index < end
        ]
        parts: list[tuple[str, int, list[str], str]] = []

        if h3s:
            # H2 到第一个 H3 之间的导语也要保留，否则长章节会丢正文。
            preamble = "".join(lines[h2.index + 1 : h3s[0].index])
            if preamble.strip():
                parts.append((preamble, h2.line, [h2.text], h2_key))

            for index, h3 in enumerate(h3s):
                part_end = (
                    h3s[index + 1].index if index + 1 < len(h3s) else end
                )
                part_body = "".join(lines[h3.index + 1 : part_end])
                if not part_body.strip():
                    continue
                key = _unique_key(f"{h2_key} > {h3.text}", used_keys)
                parts.append(
                    (part_body, h3.line, [h2.text, h3.text], key)
                )
        else:
            parts.append((body, h2.line, [h2.text], h2_key))

        part_index = 0
        for part_body, start_line, path, key in parts:
            if count_tokens(part_body) <= MAX_TOKENS:
                content = _clean(part_body)
                if content:
                    chunks.append(
                        _make_chunk(doc, content, start_line, path, key, part_index)
                    )
                    part_index += 1
                continue

            for content, paragraph_line in _split_paragraphs(part_body, start_line):
                chunks.append(
                    _make_chunk(
                        doc, content, paragraph_line, path, key, part_index
                    )
                )
                part_index += 1

    return chunks


def _scan_headings(lines: list[str], body_start_line: int) -> list[_Heading]:
    """扫描正文 H1/H2/H3；fenced code 里的 # 不算标题。"""

    headings: list[_Heading] = []
    fence: str | None = None
    fence_length = 0

    for index, line in enumerate(lines):
        stripped = line.lstrip()
        fence_match = _FENCE_RE.match(stripped)

        if fence is not None:
            if (
                fence_match
                and fence_match.group(1)[0] == fence
                and len(fence_match.group(1)) >= fence_length
            ):
                fence = None
            continue
        if fence_match:
            fence = fence_match.group(1)[0]
            fence_length = len(fence_match.group(1))
            continue

        match = _HEADING_RE.match(line)
        if match is None:
            continue
        level = len(match.group(1))
        text = _TRAILING_HASHES.sub("", match.group(2)).strip()
        if text:
            headings.append(_Heading(level, text, index, body_start_line + index))

    return headings


def _split_paragraphs(text: str, start_line: int) -> list[tuple[str, int]]:
    """按空行段落贪心装箱；代码块/表格保持完整，保留少量重叠。"""

    units = _unitize(text, start_line)
    if not units:
        return []

    chunks: list[tuple[str, int, int]] = []
    current: list[tuple[str, int, int]] = []
    current_tokens = 0

    for unit, unit_line, unit_tokens in units:
        if current and current_tokens + unit_tokens > MAX_TOKENS:
            chunks.append(_join_units(current))
            previous = current[-1]
            # 只把足够小的上一段作为下一段的重叠，避免整段重复。
            if previous[2] <= OVERLAP_TOKENS and previous[2] + unit_tokens <= MAX_TOKENS:
                current = [previous]
                current_tokens = previous[2]
            else:
                current = []
                current_tokens = 0

        if not current:
            current = []
            current_tokens = 0
        current.append((unit, unit_line, unit_tokens))
        current_tokens += unit_tokens

    if current:
        chunks.append(_join_units(current))

    if len(chunks) > 1:
        last_content, last_line, last_tokens = chunks[-1]
        prev_content, prev_line, prev_tokens = chunks[-2]
        if last_tokens < MIN_TOKENS and prev_tokens + last_tokens <= MAX_TOKENS:
            chunks[-2] = (
                f"{prev_content}\n\n{last_content}",
                prev_line,
                prev_tokens + last_tokens,
            )
            chunks.pop()

    return [(content, line) for content, line, _ in chunks]


def _unitize(text: str, start_line: int) -> list[tuple[str, int, int]]:
    """把一个章节拆成不可再分的段落单元；围栏代码块整体保留。"""

    lines = text.splitlines(keepends=True)
    units: list[tuple[str, int, int]] = []
    buffer: list[str] = []
    buffer_start = 0
    fence: str | None = None
    fence_length = 0

    for index, line in enumerate(lines):
        stripped = line.lstrip()
        fence_match = _FENCE_RE.match(stripped)

        if fence is not None:
            if buffer_start == 0 and buffer == []:
                buffer_start = index
            buffer.append(line)
            if (
                fence_match
                and fence_match.group(1)[0] == fence
                and len(fence_match.group(1)) >= fence_length
            ):
                fence = None
            continue

        if fence_match:
            if not buffer:
                buffer_start = index
            buffer.append(line)
            fence = fence_match.group(1)[0]
            fence_length = len(fence_match.group(1))
            continue

        if not line.strip():
            if buffer:
                content = "".join(buffer)
                units.append((content, start_line + buffer_start, count_tokens(content)))
                buffer = []
                continue
            continue

        if not buffer:
            buffer_start = index
        buffer.append(line)

    if buffer:
        content = "".join(buffer)
        units.append((content, start_line + buffer_start, count_tokens(content)))

    return units


def _join_units(units: list[tuple[str, int, int]]) -> tuple[str, int, int]:
    """把若干单元拼成正文；返回 (content, 起始行, 估算 token)。"""

    content = "\n\n".join(unit.rstrip("\n") for unit, _, _ in units)
    return _clean(content), units[0][1], count_tokens(content)


def _make_chunk(
    doc: KnowledgeDoc,
    content: str,
    source_line: int,
    path: list[str],
    section_key: str,
    part_index: int | None,
) -> Chunk:
    """用现有 Chunk 字段承载 knowledge 章节，不新增契约字段。"""

    context = (
        f"分类: {doc.categories[0]} | 文档: {doc.title} | "
        f"章节: {' > '.join(path)}"
    )
    return build_chunk(
        chunk_id=knowledge_chunk_id(doc.record_id, section_key, part_index),
        record_id=doc.record_id,
        source_type="knowledge",
        source_path=doc.source_path,
        source_line=source_line,
        challenge=doc.categories[0],
        name=doc.title,
        technique="",
        status="",
        categories=list(doc.categories),
        tags=_doc_tags(doc),
        kind="section",
        evidence_role="reference",
        item_index=-1,
        part_index=0 if part_index is None else part_index,
        content=content,
        context_header=context,
        record_hash=doc.record_hash,
    )


def _doc_tags(doc: KnowledgeDoc) -> list[str]:
    """将 topics/signals 映射为现有 tags 字段里的前缀标签。"""

    tags: list[str] = []
    for prefix, values in (("topic", doc.topics), ("signal", doc.signals)):
        for value in values:
            tag = f"{prefix}:{slugify(value)}"
            if tag not in tags:
                tags.append(tag)
    return tags


def _unique_key(base: str, used: set[str]) -> str:
    """同一文档内重名章节追加序号，保证 chunk_id 唯一。"""

    key = base
    suffix = 2
    while key in used:
        key = f"{base} {suffix}"
        suffix += 1
    used.add(key)
    return key


def _clean(value: str) -> str:
    """只去掉首尾换行，保留缩进和代码内容。"""

    return value.strip("\n")
