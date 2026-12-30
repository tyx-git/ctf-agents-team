"""dense + FTS 的混合检索、record 聚合与三态判断。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any

from embeddings.base import EmbeddingProvider

from retrieval.dense import DenseRetriever
from retrieval.fts import FtsRetriever
from retrieval.fusion import FusedChunk, rrf_fuse
from retrieval.metadata import MetadataWeights, metadata_bonus
from retrieval.records import RecordHit, aggregate_records


class RetrievalState(str, Enum):
    GROUNDED = "grounded"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    NO_ANSWER = "no_answer"


@dataclass(frozen=True)
class Thresholds:
    """三态阈值，作用在 record 的 dense 置信度上；必须满足 weak <= answer。"""

    answer: float = 0.6374
    weak: float = 0.5900

    def __post_init__(self) -> None:
        if self.answer < 0 or self.weak < 0:
            raise ValueError("thresholds must be non-negative")
        if self.weak > self.answer:
            raise ValueError("weak threshold must not exceed answer threshold")


@dataclass(frozen=True)
class RetrievalResult:
    query: str
    records: tuple[RecordHit, ...]
    chunks: tuple[FusedChunk, ...]
    state: RetrievalState
    diagnostics: dict[str, Any]


class HybridRetriever:
    """分别调用 dense 与 FTS，手工 RRF 后按 record 输出三态。"""

    def __init__(
        self,
        index_dir: str | Path,
        manifest_path: str | Path,
        provider: EmbeddingProvider,
        *,
        table_name: str = "chunks",
        candidate_limit: int = 50,
        dense_weight: float = 2.0,
        fts_weight: float = 1.0,
        rrf_k: int = 60,
        metadata_weights: MetadataWeights = MetadataWeights(),
        thresholds: Thresholds = Thresholds(),
    ) -> None:
        if candidate_limit <= 0:
            raise ValueError("candidate_limit must be positive")
        if dense_weight < 0 or fts_weight < 0:
            raise ValueError("weights must be non-negative")

        self.dense = DenseRetriever(index_dir, manifest_path, provider, table_name=table_name)
        self.fts = FtsRetriever(index_dir, manifest_path, table_name=table_name)
        self.candidate_limit = candidate_limit
        self.dense_weight = dense_weight
        self.fts_weight = fts_weight
        self.rrf_k = rrf_k
        self.metadata_weights = metadata_weights
        self.thresholds = thresholds

    def _fuse(
        self,
        query: str,
        filters: Mapping[str, str | Sequence[str]] | None,
    ) -> tuple[list[FusedChunk], int, int]:
        dense_hits = self.dense.search(
            query,
            limit=self.candidate_limit,
            filters=filters,
        )
        fts_hits = self.fts.search(
            query,
            limit=self.candidate_limit,
            filters=filters,
        )
        fused = rrf_fuse(
            dense_hits,
            fts_hits,
            k=self.rrf_k,
            dense_weight=self.dense_weight,
            fts_weight=self.fts_weight,
        )
        weighted = [
            replace(
                item,
                score=item.score
                + metadata_bonus(item.chunk, query, weights=self.metadata_weights).total,
            )
            for item in fused
        ]
        weighted.sort(key=lambda item: (-item.score, item.chunk.chunk_id))
        return weighted, len(dense_hits), len(fts_hits)

    def search(
        self,
        query: str,
        *,
        limit: int = 50,
        filters: Mapping[str, str | Sequence[str]] | None = None,
    ) -> list[FusedChunk]:
        """返回融合并加权的 chunk 列表。"""

        if limit <= 0:
            raise ValueError("limit must be positive")
        weighted, _, _ = self._fuse(query, filters)
        return weighted[:limit]

    def search_records(
        self,
        query: str,
        *,
        limit: int = 10,
        filters: Mapping[str, str | Sequence[str]] | None = None,
    ) -> list[RecordHit]:
        fused = self.search(query, limit=self.candidate_limit, filters=filters)
        return aggregate_records(fused, limit=limit)

    def retrieve(
        self,
        query: str,
        *,
        limit: int = 10,
        filters: Mapping[str, str | Sequence[str]] | None = None,
    ) -> RetrievalResult:
        fused, dense_count, fts_count = self._fuse(query, filters)
        records = [
            replace(
                record,
                exact_name=metadata_bonus(
                    record.best_chunk.chunk,
                    query,
                    weights=self.metadata_weights,
                ).exact_name
                > 0,
            )
            for record in aggregate_records(fused, limit=limit)
        ]
        state = classify_state(records, self.thresholds)

        top_score = records[0].score if records else 0.0
        top_confidence = records[0].confidence if records else 0.0
        diagnostics = {
            "retriever": "hybrid",
            "candidate_limit": self.candidate_limit,
            "dense_candidates": dense_count,
            "fts_candidates": fts_count,
            "fused_candidates": len(fused),
            "record_count": len(records),
            "top_record_id": records[0].record_id if records else None,
            "top_score": top_score,
            "top_confidence": top_confidence,
            "top_exact_name": records[0].exact_name if records else False,
            "state": state.value,
            "answer_threshold": self.thresholds.answer,
            "weak_threshold": self.thresholds.weak,
            "fts_tokenizer": self.fts.manifest.fts.tokenizer if self.fts.manifest.fts else None,
        }
        chunks = tuple(item for record in records for item in record.chunks)
        return RetrievalResult(
            query=query,
            records=tuple(records),
            chunks=chunks,
            state=state,
            diagnostics=diagnostics,
        )


def classify_state(
    records: list[RecordHit] | tuple[RecordHit, ...],
    thresholds: Thresholds,
) -> RetrievalState:
    """按最高 record 的 dense 置信度判断三态；精确题名直接视为 grounded。"""

    if not records:
        return RetrievalState.NO_ANSWER
    top = records[0]
    if top.exact_name:
        return RetrievalState.GROUNDED
    if top.confidence < thresholds.weak:
        return RetrievalState.NO_ANSWER
    if top.confidence < thresholds.answer:
        return RetrievalState.INSUFFICIENT_EVIDENCE
    return RetrievalState.GROUNDED
