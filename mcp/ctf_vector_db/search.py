"""Search helpers for ctf-vector-db.

The initial search path supports deterministic in-memory search for tests and
small offline use. LanceDB hybrid search will use the same result shape.
"""

from __future__ import annotations

import math
from typing import Any


class SearchError(RuntimeError):
    """Raised when a search cannot be performed."""


def filter_rows(
    rows: list[dict[str, Any]],
    *,
    challenge: str | None = None,
    status: str | None = None,
    technique_tag: list[str] | None = None,
    kind: str | None = None,
) -> list[dict[str, Any]]:
    """Filter serialized chunk rows by stable metadata."""

    wanted_tags = {tag.lower() for tag in technique_tag or []}
    result: list[dict[str, Any]] = []
    for row in rows:
        if challenge and row.get("challenge") != challenge:
            continue
        if status and row.get("status") != status:
            continue
        if kind and row.get("kind") != kind:
            continue
        if wanted_tags:
            row_tags = {part.strip().lower() for part in str(row.get("technique_tag", "")).split(",") if part.strip()}
            if not wanted_tags <= row_tags:
                continue
        result.append(row)
    return result


def memory_search(
    rows: list[dict[str, Any]],
    *,
    query: str,
    query_vector: list[float] | None = None,
    challenge: str | None = None,
    status: str | None = None,
    technique_tag: list[str] | None = None,
    kind: str | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Search rows using a simple lexical + optional vector score.

    This is intentionally simple and deterministic. It provides test coverage
    for filtering/result shape before the LanceDB hybrid backend is enabled.
    """

    if not query.strip():
        raise SearchError("query must not be empty")
    limit = max(1, min(limit, 20))
    filtered = filter_rows(
        rows,
        challenge=challenge,
        status=status,
        technique_tag=technique_tag,
        kind=kind,
    )
    scored = []
    for row in filtered:
        lexical = _lexical_score(query, str(row.get("content", "")))
        vector = _vector_score(query_vector, row.get("vector")) if query_vector is not None else 0.0
        score = lexical + vector
        if score > 0:
            scored.append((_result_from_row(row, score), score))

    scored.sort(key=lambda item: (-item[1], item[0]["id"]))
    return [item[0] for item in scored[:limit]]


def rows_to_results(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_result_from_row(row, _row_score(row)) for row in rows]


def ensure_index_exists(exists: bool) -> None:
    if not exists:
        raise SearchError("index does not exist; call build_exp_index first")


def ensure_index_fresh(stale: bool) -> None:
    if stale:
        raise SearchError("index is stale; call update_exp_index first")


def _result_from_row(row: dict[str, Any], score: float) -> dict[str, Any]:
    result = {
        "id": row.get("id", ""),
        "score": score,
        "challenge": row.get("challenge", ""),
        "name": row.get("name", ""),
        "technique_tag": row.get("technique_tag", ""),
        "kind": row.get("kind", ""),
        "content": row.get("content", ""),
    }
    if row.get("kind") == "fail":
        result.update(
            {
                "approach": row.get("approach", ""),
                "why_failed": row.get("why_failed", ""),
                "lesson": row.get("lesson", ""),
            }
        )
    return result


def _row_score(row: dict[str, Any]) -> float:
    if "_relevance_score" in row:
        return float(row["_relevance_score"])
    if "_score" in row:
        return float(row["_score"])
    if "_distance" in row:
        return 1.0 / (1.0 + float(row["_distance"]))
    return 0.0


def _lexical_score(query: str, content: str) -> float:
    query_lower = query.lower()
    content_lower = content.lower()
    score = 0.0
    if query_lower in content_lower:
        score += 2.0
    for token in query_lower.split():
        if token and token in content_lower:
            score += 1.0
    return score


def _vector_score(query_vector: list[float] | None, row_vector: Any) -> float:
    if not query_vector or not isinstance(row_vector, list) or len(query_vector) != len(row_vector):
        return 0.0
    dot = sum(float(a) * float(b) for a, b in zip(query_vector, row_vector))
    q_norm = math.sqrt(sum(float(value) * float(value) for value in query_vector))
    r_norm = math.sqrt(sum(float(value) * float(value) for value in row_vector))
    if q_norm == 0 or r_norm == 0:
        return 0.0
    return dot / (q_norm * r_norm)
