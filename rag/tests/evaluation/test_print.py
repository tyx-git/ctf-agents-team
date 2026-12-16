"""评测汇总的呈现：着色只是装饰，``--json`` 路径不受影响。"""

from __future__ import annotations

import io

import term
from evaluation import retrieval, structural

_REPORT = {
    "query_count": 92,
    "answerable_count": 62,
    "no_answer_count": 30,
    "k": 10,
    "aggregate": {
        "recall_at_k": 0.912,
        "mrr": 0.845,
        "ndcg_at_k": 0.878,
        "precision_at_k": 0.412,
        "hit_rate_at_k": 0.983,
        "primary_hit": 0.951,
        "kind_recall": 0.9,
        "chunk_recall": 0.88,
        "negative_leakage": 0.02,
        "forbidden_leakage": 0.0,
        "citation_validity": 1.0,
        "same_record_rate": 0.95,
        "no_answer_accuracy": 0.93,
        "grounded_recall": 0.9,
        "insufficient_rate": 0.05,
        "false_grounded_rate": 0.01,
    },
    "by_question_type": {
        "conditional": {"queries": 24, "recall_at_k": 1.0, "mrr": 0.787, "ndcg_at_k": 0.839},
        "unanswerable": {"queries": 30, "recall_at_k": None, "mrr": None, "ndcg_at_k": None},
    },
    "by_difficulty": {
        "evidence_span": {
            "multi_chunk": {"queries": 44, "recall_at_k": 0.992, "mrr": 0.831, "ndcg_at_k": 0.855}
        },
        "hops": {"2": {"queries": 20, "recall_at_k": 0.958, "mrr": 0.917, "ndcg_at_k": 0.875}},
    },
}

_STATS = {
    "exp": {"records": 10, "chunks": 30, "by_kind": {"record": 10}, "warnings": []},
    "knowledge": {"docs": 5, "chunks": 40, "no_h2": 0, "warnings": ["x"]},
    "chunks": {
        "total": 70,
        "unique_ids": 70,
        "empty": 0,
        "token_p50": 120,
        "token_p95": 600,
        "token_max": 900,
        "over_max": 0,
        "over_max_code": 1,
        "source_line_out_of_range": 0,
        "missing_source_files": 0,
    },
    "sections": {"h2_total": 22, "h2_uncovered": 0, "prefix_docs": 5, "prefix_chars": 300},
}


def _render(fn, payload, enabled: bool) -> str:
    buffer = io.StringIO()
    fn(payload, term.Console(buffer, enabled=enabled))
    return buffer.getvalue()


def test_retrieval_summary_colour_only_decorates() -> None:
    plain = _render(retrieval._print_summary, _REPORT, False)
    coloured = _render(retrieval._print_summary, _REPORT, True)

    assert "\x1b[" not in plain
    assert "\x1b[" in coloured
    assert term.strip_ansi(coloured) == plain
    assert "queries=92 answerable=62 no_answer=30 k=10" in plain
    assert "Recall@k=0.912 MRR=0.845 nDCG@k=0.878 P@k=0.412" in plain
    assert "HitRate@k=0.983 primary_hit=0.951" in plain
    # 切片里没有指标时输出 n/a，而不是崩掉。
    assert "切片 type=unanswerable n=30 Recall=n/a MRR=n/a nDCG=n/a" in plain
    assert "切片 span=multi_chunk n=44 Recall=0.992 MRR=0.831 nDCG=0.855" in plain
    assert "切片 hops=2 n=20 Recall=0.958 MRR=0.917 nDCG=0.875" in plain


def test_retrieval_leakage_uses_error_style() -> None:
    coloured = _render(retrieval._print_summary, _REPORT, True)

    assert "\033[1;91m0.020\033[0m" in coloured
    # 零泄漏不上错误色。
    assert "\033[1;91m0.000\033[0m" not in coloured


def test_structural_summary_colour_only_decorates() -> None:
    plain = _render(structural._print_summary, _STATS, False)
    coloured = _render(structural._print_summary, _STATS, True)

    assert "\x1b[" not in plain
    assert term.strip_ansi(coloured) == plain
    assert "knowledge: 5 docs, 40 chunks; no_h2=0; warnings=1" in plain


def test_structural_problems_use_error_style() -> None:
    stats = {**_STATS, "chunks": {**_STATS["chunks"], "over_max": 3}}

    coloured = _render(structural._print_summary, stats, True)

    assert "\033[1;91m3\033[0m" in coloured
