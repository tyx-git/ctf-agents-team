"""dense / FTS 候选的 RRF 融合。"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from retrieval.dense import RetrievedChunk


@dataclass(frozen=True)
class FusedChunk:
    """融合后的一个 chunk；rank 从 1 开始，单路未命中为 None。"""

    chunk: RetrievedChunk
    score: float
    dense_rank: int | None
    fts_rank: int | None
    sources: tuple[str, ...]
    dense_score: float | None = None
    fts_score: float | None = None


def rrf_fuse(
    dense: Iterable[RetrievedChunk],
    fts: Iterable[RetrievedChunk],
    *,
    k: int = 60,
    dense_weight: float = 1.0,
    fts_weight: float = 1.0,
) -> list[FusedChunk]:
    """标准 RRF：score += weight / (k + rank)，按 chunk_id 去重。"""

    if k <= 0:
        raise ValueError("k must be positive")
    if dense_weight < 0 or fts_weight < 0:
        raise ValueError("weights must be non-negative")

    merged: dict[str, dict[str, object]] = {}
    for source, hits, weight in (
        ("dense", dense, dense_weight),
        ("fts", fts, fts_weight),
    ):
        seen: set[str] = set()
        for rank, chunk in enumerate(hits, start=1):
            if chunk.chunk_id in seen:
                continue
            seen.add(chunk.chunk_id)
            item = merged.setdefault(
                chunk.chunk_id,
                {
                    "chunk": chunk,
                    "score": 0.0,
                    "dense_rank": None,
                    "fts_rank": None,
                    "sources": set(),
                    "dense_score": None,
                    "fts_score": None,
                },
            )
            item["score"] = float(item["score"]) + weight / (k + rank)
            item[f"{source}_rank"] = rank
            item[f"{source}_score"] = chunk.score
            item["sources"].add(source)

    fused = [
        FusedChunk(
            chunk=item["chunk"],  # type: ignore[arg-type]
            score=float(item["score"]),  # type: ignore[arg-type]
            dense_rank=item["dense_rank"],  # type: ignore[arg-type]
            fts_rank=item["fts_rank"],  # type: ignore[arg-type]
            sources=tuple(sorted(item["sources"])),  # type: ignore[arg-type]
            dense_score=item["dense_score"],  # type: ignore[arg-type]
            fts_score=item["fts_score"],  # type: ignore[arg-type]
        )
        for item in merged.values()
    ]
    fused.sort(key=lambda item: (-item.score, item.chunk.chunk_id))
    return fused
