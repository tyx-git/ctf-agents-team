"""融合分数上的轻量元数据加权。"""

from __future__ import annotations

import re
from dataclasses import dataclass

from retrieval.dense import RetrievedChunk

_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.+-]*|[0-9][A-Za-z0-9_.+-]*")
_STOP_WORDS = {
    "the",
    "and",
    "for",
    "how",
    "what",
    "why",
    "with",
    "from",
    "into",
    "this",
    "that",
    "ctf",
}


@dataclass(frozen=True)
class MetadataWeights:
    """各项加权的上界；默认值按 55 条种子集设计，评测后可调。"""

    exact_name: float = 0.004
    tag_match: float = 0.001
    solved: float = 0.0005
    access: float = 0.0005


@dataclass(frozen=True)
class MetadataBonus:
    total: float
    exact_name: float
    tag_matches: tuple[str, ...]
    solved: float
    access: float


def _normalize(text: str) -> str:
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", text.casefold())


def metadata_bonus(
    chunk: RetrievedChunk,
    query: str,
    *,
    weights: MetadataWeights = MetadataWeights(),
) -> MetadataBonus:
    """按标题、标签/技术链、状态、证据类型计算加权明细。"""

    query_norm = _normalize(query)
    name_norm = _normalize(chunk.name)
    exact = 0.0
    if len(name_norm) >= 3 and query_norm:
        if name_norm in query_norm or query_norm in name_norm:
            exact = weights.exact_name

    haystack = " ".join([*chunk.tags, chunk.technique]).casefold()
    tokens = {
        token.casefold()
        for token in _TOKEN_RE.findall(query)
        if len(token) >= 2 and token.casefold() not in _STOP_WORDS
    }
    matched = tuple(sorted(token for token in tokens if token in haystack))[:3]
    tag_bonus = weights.tag_match * len(matched)

    solved = weights.solved if chunk.status == "solved" else 0.0
    access = weights.access if chunk.kind == "access" else 0.0

    return MetadataBonus(
        total=exact + tag_bonus + solved + access,
        exact_name=exact,
        tag_matches=matched,
        solved=solved,
        access=access,
    )
