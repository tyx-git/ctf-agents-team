"""把 chunk 级融合结果聚合成 record 级结果。"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from retrieval.fusion import FusedChunk


@dataclass(frozen=True)
class RecordHit:
    """一个 record 的最高分证据与最多两条证据链。"""

    record_id: str
    score: float
    best_chunk: FusedChunk
    chunks: tuple[FusedChunk, ...]
    source_type: str
    name: str
    source_path: str
    source_line: int
    confidence: float = 0.0
    exact_name: bool = False


def aggregate_records(
    fused: Iterable[FusedChunk],
    *,
    limit: int = 10,
    max_chunks: int = 2,
    coverage_bonus: float = 0.001,
) -> list[RecordHit]:
    """按 record 取最高分；同一 record 的 dense+FTS 双命中给 coverage bonus。"""

    if limit <= 0:
        raise ValueError("limit must be positive")
    if max_chunks <= 0:
        raise ValueError("max_chunks must be positive")

    groups: dict[str, list[FusedChunk]] = {}
    for item in fused:
        groups.setdefault(item.chunk.record_id, []).append(item)

    records: list[RecordHit] = []
    for record_id, items in groups.items():
        items.sort(key=lambda item: (-item.score, item.chunk.chunk_id))
        best = items[0]
        sources = {source for item in items for source in item.sources}
        coverage = coverage_bonus if {"dense", "fts"}.issubset(sources) else 0.0
        dense_scores = [
            item.dense_score for item in items if item.dense_score is not None
        ]
        confidence = max(dense_scores) if dense_scores else 0.0
        records.append(
            RecordHit(
                record_id=record_id,
                score=best.score + coverage,
                best_chunk=best,
                chunks=tuple(items[:max_chunks]),
                source_type=best.chunk.source_type,
                name=best.chunk.name,
                source_path=best.chunk.source_path,
                source_line=best.chunk.source_line,
                confidence=confidence,
            )
        )

    records.sort(key=lambda item: (-item.score, item.best_chunk.chunk.chunk_id))
    return records[:limit]
