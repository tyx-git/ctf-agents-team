"""把检索结果整理成给 LLM 的编号证据块，并解析答案里的引用编号。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_CITATION_PATTERN = re.compile(r"\[(\d+)\]")
# 引用编号：独立出现的 [n] 或连续串 [1][2]；紧贴标识符的 buf[8]、chunks[0]、
# header[4] 是数组下标，不能剥——用后顾断言保护。parse_citations 与
# strip_citations 共用这一条规则，避免一个当成引用、另一个不当成引用。
_CITATION_RUN = re.compile(r"(?<![\w`\]\)])(?:\[\d+\])+")
# 围栏行本身（``` 或 ~~~，允许语言标注），围栏内的正文要原样保留。
_FENCE_PATTERN = re.compile(r"^\s{0,3}(?:```|~~~)")
_HEADING_PATTERN = re.compile(r"^\s{0,3}#{1,6}\s+")
_QUOTE_PATTERN = re.compile(r"^\s{0,3}>\s?")
_LIST_PATTERN = re.compile(r"^\s{0,3}[-*+]\s+")
_ORDERED_LIST_PATTERN = re.compile(r"^\s{0,3}\d+[.)]\s+")
# 只删表格分隔行；“p*q==n” 这类单个 *、位运算里的 | 都不能碰。
_TABLE_SEPARATOR = re.compile(r"^\s*\|?[\s:|-]+\|?\s*$")
_INLINE_CODE = re.compile(r"`([^`\n]+)`")
_BOLD_ITALIC_STAR = re.compile(r"\*\*\*([^*\n]+)\*\*\*")
_BOLD_STAR = re.compile(r"\*\*(.+?)\*\*")
_BOLD_UNDER = re.compile(r"__(.+?)__")
_IMAGE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
# 只折叠成对的格式标签（<b>x</b>、<code>x</code>），其他尖括号一律保留：
# List<String>、if (a<b>c)、<flag>、<pkg>、<img src=x onerror=...> 都是技术内容，
# 按“HTML 标签”删掉会让参考答案与答案掉词，直接污染 correctness/faithfulness。
_HTML_PAIR = re.compile(
    r"<(b|i|u|s|em|strong|code|kbd|span|mark|small|sub|sup|del|ins)>"
    r"(.+?)</\1>",
    re.IGNORECASE,
)
# 证据正文截断时追加的标记；它也算进 max_chars 预算。
_TRUNCATION_SUFFIX = "\n…（已截断）"
# 上下文预算：12000 字符时 55 条可判定题里只有 3 条还会截断证据（6000 时 37 条），
# 证据条数从平均 7.85 涨到 9.40；16000 与 12000 等效（受 max_records×max_chunks 上限约束）。
DEFAULT_MAX_CHARS = 12000


@dataclass(frozen=True)
class Evidence:
    """一条进入提示词的证据；``index`` 是 1 起的引用编号。"""

    index: int
    record_id: str
    source_path: str
    source_line: int
    kind: str
    evidence_role: str
    name: str
    content: str

    def render(self) -> str:
        return (
            f"[{self.index}] {self.source_path}:{self.source_line} | "
            f"{self.name or self.record_id} | {self.kind}/{self.evidence_role}\n"
            f"{self.content}"
        )


@dataclass(frozen=True)
class ContextBundle:
    """一次生成所需的全部输入：证据列表与拼好的文本。"""

    state: str
    evidence: tuple[Evidence, ...]
    text: str


def _strip_code(text: str) -> str:
    """屏蔽围栏代码块与行内代码，只给引用解析用。

    代码里的 ``buf[8]``、``arr[3]`` 是数组下标，不是证据引用；替换成空格而不是
    删除，避免前后文粘连后拼出新的 ``[n]``。Markdown 链接 ``[1](url)`` 先折成
    文本 ``1``，否则会被误认成第 1 条引用（与 :func:`plain_text` 的判断保持一致）。
    """

    lines: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if _FENCE_PATTERN.match(line):
            in_fence = not in_fence
            lines.append("")
            continue
        lines.append(
            "" if in_fence else _INLINE_CODE.sub(" ", _LINK.sub(r"\1", line))
        )
    return "\n".join(lines)


def _fold_html_pairs(text: str) -> str:
    """反复折叠嵌套的成对格式标签，直到不再变化。"""

    previous = None
    while previous != text:
        previous = text
        text = _HTML_PAIR.sub(r"\2", text)
    return text


def plain_text(text: str) -> str:
    """把答案里的 Markdown 标记折叠成纯文本，供 judge 与拒答判断使用。

    只去标记、不减内容：围栏内的正文（注释、列表、``buf[8]``）原样保留，
    代码块外才去掉标题/引用/列表符号、表格分隔行、行内代码反引号、加粗与链接外壳。
    单个 ``*``、单个 ``_`` 与 ``|`` 一律不动，避免破坏 ``p*q==n``、``pop_rdi``、
    ``(flags7 & 0xF0) | (flags6 >> 4)`` 这类技术写法。
    尖括号只折叠成对的格式标签（``<b>x</b>``、``<code>x</code>``）；
    ``List<String>``、``<abi>``、``<pkg>`` 这类技术写法原样保留。
    """

    if not text:
        return ""

    lines: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if _FENCE_PATTERN.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            lines.append(line)
            continue
        if "|" in line and _TABLE_SEPARATOR.match(line):
            continue
        line = _HEADING_PATTERN.sub("", line)
        line = _QUOTE_PATTERN.sub("", line)
        line = _LIST_PATTERN.sub("", line)
        line = _ORDERED_LIST_PATTERN.sub("", line)
        line = _IMAGE.sub(r"\1", line)
        line = _LINK.sub(r"\1", line)
        line = _BOLD_ITALIC_STAR.sub(r"\1", line)
        line = _BOLD_STAR.sub(r"\1", line)
        line = _BOLD_UNDER.sub(r"\1", line)
        line = _INLINE_CODE.sub(r"\1", line)
        line = _fold_html_pairs(line)
        lines.append(line)
    return "\n".join(lines).strip()


def parse_citations(text: str) -> list[int]:
    """提取答案里的 ``[n]`` 编号，去重且保持首次出现顺序。

    先屏蔽围栏代码块与行内代码，再按 ``_CITATION_RUN`` 的边界规则识别：紧贴
    ASCII 标识符、``)``、``]``、反引号的 ``[n]`` 是数组下标或函数结果索引
    （``bins[64]``、``unpack_from(...)[0]``），不算引用；连续串 ``[1][2]`` 整体
    识别，逐个取出编号。
    """

    seen: list[int] = []
    for run in _CITATION_RUN.finditer(_strip_code(text)):
        for match in _CITATION_PATTERN.finditer(run.group(0)):
            number = int(match.group(1))
            if number not in seen:
                seen.append(number)
    return seen


def strip_citations(text: str) -> str:
    """去掉 ``[n]`` 引用编号，保留 ``buf[8]`` 这类下标；顺手压缩多余空格。

    只用于 judge 输入与事实去重键：证据块里的 ``[n]`` 是索引，必须保留；
    拒答识别要用 ``[n]`` 判断“正在作答”，也不经过本函数。
    """

    if not text:
        return ""
    cleaned = _CITATION_RUN.sub("", text)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"[ \t]+(?=[，。；：、！？])", "", cleaned)
    return re.sub(r"[ \t]+$", "", cleaned, flags=re.MULTILINE)


def judge_text(text: str) -> str:
    """judge 判分输入：折叠 Markdown 后去掉引用编号（保留技术下标）。"""

    return strip_citations(plain_text(text))


def build_context(
    result: Any,
    *,
    max_records: int = 5,
    max_chunks: int = 2,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> ContextBundle:
    """把检索结果裁成编号证据；证据按 record 顺序排列，超预算时截断正文。"""

    if max_records < 1 or max_chunks < 1:
        raise ValueError("max_records 与 max_chunks 必须为正")

    evidence: list[Evidence] = []
    remaining = max_chars
    per_record: dict[str, int] = {}
    records = getattr(result, "records", ()) or ()

    for record in records:
        record_id = record.record_id
        if len(per_record) >= max_records and record_id not in per_record:
            break
        chunks = per_record.get(record_id, 0)
        for fused in getattr(record, "chunks", ()) or ():
            if chunks >= max_chunks or remaining <= 0:
                break
            chunk = fused.chunk
            content = chunk.content
            if len(content) > remaining:
                # 后缀也计入预算，否则总长会超出 max_chars；预算比后缀还小时
                # 不加标记、按剩余长度硬截，保证不越界。
                if remaining > len(_TRUNCATION_SUFFIX):
                    keep = remaining - len(_TRUNCATION_SUFFIX)
                    content = content[:keep].rstrip() + _TRUNCATION_SUFFIX
                else:
                    content = content[:remaining]
            evidence.append(
                Evidence(
                    index=len(evidence) + 1,
                    record_id=chunk.record_id,
                    source_path=chunk.source_path,
                    source_line=chunk.source_line,
                    kind=chunk.kind,
                    evidence_role=chunk.evidence_role,
                    name=chunk.name,
                    content=content,
                )
            )
            remaining -= len(content)
            per_record[record_id] = chunks + 1
            chunks += 1

    text = "\n\n".join(item.render() for item in evidence)
    return ContextBundle(
        state=str(getattr(result.state, "value", result.state)),
        evidence=tuple(evidence),
        text=text,
    )


__all__ = [
    "DEFAULT_MAX_CHARS",
    "ContextBundle",
    "Evidence",
    "build_context",
    "judge_text",
    "parse_citations",
    "plain_text",
    "strip_citations",
]
