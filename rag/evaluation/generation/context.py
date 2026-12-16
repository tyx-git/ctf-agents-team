"""把检索结果整理成给 LLM 的编号证据块，并解析答案里的引用编号。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_CITATION_PATTERN = re.compile(r"\[(\d+)\]")


@dataclass(frozen=True)
class Evidence:
    """一条进入提示词的证据；``index`` 是 1 起的引用编号。"""

    index: int
    chunk_id: str
    record_id: str
    source_type: str
    source_path: str
    source_line: int
    kind: str
    evidence_role: str
    name: str
    content: str
    score: float = 0.0

    def render(self) -> str:
        return (
            f"[{self.index}] {self.source_path}:{self.source_line} | "
            f"{self.name or self.record_id} | {self.kind}/{self.evidence_role}\n"
            f"{self.content}"
        )


@dataclass(frozen=True)
class ContextBundle:
    """一次生成所需的全部输入：证据列表与拼好的文本。"""

    query: str
    state: str
    evidence: tuple[Evidence, ...]
    text: str


def parse_citations(text: str) -> list[int]:
    """提取答案里的 ``[n]`` 编号，去重且保持首次出现顺序。"""

    seen: list[int] = []
    for match in _CITATION_PATTERN.finditer(text):
        number = int(match.group(1))
        if number not in seen:
            seen.append(number)
    return seen


def build_context(
    result: Any,
    *,
    max_records: int = 5,
    max_chunks: int = 2,
    max_chars: int = 6000,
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
                content = content[:remaining].rstrip() + "\n…（已截断）"
            evidence.append(
                Evidence(
                    index=len(evidence) + 1,
                    chunk_id=chunk.chunk_id,
                    record_id=chunk.record_id,
                    source_type=chunk.source_type,
                    source_path=chunk.source_path,
                    source_line=chunk.source_line,
                    kind=chunk.kind,
                    evidence_role=chunk.evidence_role,
                    name=chunk.name,
                    content=content,
                    score=float(fused.score),
                )
            )
            remaining -= len(content)
            per_record[record_id] = chunks + 1
            chunks += 1

    text = "\n\n".join(item.render() for item in evidence)
    return ContextBundle(
        query=result.query,
        state=str(getattr(result.state, "value", result.state)),
        evidence=tuple(evidence),
        text=text,
    )


__all__ = ["ContextBundle", "Evidence", "build_context", "parse_citations"]
