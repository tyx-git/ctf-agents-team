"""评测汇总的呈现：着色只是装饰，``--json`` 路径不受影响。"""

from __future__ import annotations

import io

import term
from evaluation import retrieval, structural
from evaluation.generation.metrics import _print_summary as generation_summary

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


_GENERATION_REPORT = {
    "config": {
        "model": "fake-model",
        "thresholds": {"answer": 0.6374, "weak": 0.59, "source": "default"},
    },
    "aggregate": {
        "queries": 3,
        "answerable": 3,
        "no_answer": 0,
        "abstained": 0,
        "early_abstain": 0,
        "refusal_recall": None,
        "refusal_recall_ci": None,
        "false_abstention_rate": 0.0,
        "false_abstention_rate_ci": (0.0, 0.5615),
        "grounded_rate": 1.0,
        "faithfulness": 0.2,
        "claims": 10,
        "supported_claims": 2,
        "partial_claims": 0,
        "contradicted_claims": 0,
        "missing_verdicts": 0,
        "missing_verdict_rate": 0.0,
        "contradiction_rate": 0.0,
        "missing_judgements": {},
        "missing_judgements_total": 0,
        "answer_relevance": 0.9,
        "answer_correctness": 0.9,
        "completeness": 0.9,
        "context_recall": 0.9,
        "context_precision": 0.9,
        "citation_validity": 1.0,
        "answered_with_citation": 1.0,
        "faithfulness_repeat_queries": 0,
        "faithfulness_gap_mean": None,
        "faithfulness_gap_max": None,
        "judge_failures": 0,
        "failed_queries": [],
        "mean_latency_ms": 5.0,
        "hallucination_rate": 0.8,
        "by_question_type": {},
        "by_hops": {},
        "by_evidence_span": {},
    },
}


def _generation_report(**aggregate: object) -> dict:
    return {
        **_GENERATION_REPORT,
        "aggregate": {**_GENERATION_REPORT["aggregate"], **aggregate},
    }


def test_generation_hallucination_rate_is_graded_as_lower_is_better() -> None:
    coloured = _render(generation_summary, _GENERATION_REPORT, True)

    # 忠实度 0.2 与幻觉率 0.8 是同一个信号，颜色必须一致地落到“问题”色。
    assert "\033[1;91m0.200\033[0m" in coloured
    assert "\033[1;91m0.800\033[0m" in coloured
    assert "\033[1;92m0.800\033[0m" not in coloured


def test_generation_refusal_recall_follows_its_value() -> None:
    missed = _render(
        generation_summary,
        _generation_report(
            refusal_recall=0.0, refusal_recall_ci=(0.0, 0.5615)
        ),
        True,
    )
    perfect = _render(
        generation_summary,
        _generation_report(refusal_recall=1.0, refusal_recall_ci=(0.34, 1.0)),
        True,
    )

    assert "\033[1;91m0.000 [0.00, 0.56]\033[0m" in missed
    assert "\033[1;92m1.000 [0.34, 1.00]\033[0m" in perfect


def test_generation_false_abstention_rate_is_lower_is_better() -> None:
    all_refused = _render(
        generation_summary,
        _generation_report(
            false_abstention_rate=1.0, false_abstention_rate_ci=(0.34, 1.0)
        ),
        True,
    )
    none_refused = _render(generation_summary, _GENERATION_REPORT, True)

    assert "\033[1;91m1.000 [0.34, 1.00]\033[0m" in all_refused
    assert "\033[1;92m0.000 [0.00, 0.56]\033[0m" in none_refused


def test_generation_undefined_metric_stays_muted() -> None:
    coloured = _render(generation_summary, _GENERATION_REPORT, True)

    assert "\033[2mn/a\033[0m" in coloured
    assert "\033[1;92mn/a\033[0m" not in coloured


def _slice(queries: int, **values: object) -> dict:
    return {
        "queries": queries,
        "faithfulness": values.get("faithfulness", 0.5),
        "answer_correctness": values.get("answer_correctness", 0.4),
        "completeness": values.get("completeness", 0.3),
    }


def test_generation_summary_colour_only_decorates() -> None:
    report = _generation_report(
        by_question_type={"single_hop": _slice(3)},
        by_evidence_span={"multi_chunk": _slice(2), "cross_document": _slice(1)},
        by_hops={"1": _slice(3)},
    )
    plain = _render(generation_summary, report, False)
    coloured = _render(generation_summary, report, True)

    assert "\x1b[" not in plain
    assert "\x1b[" in coloured
    assert term.strip_ansi(coloured) == plain
    assert "三态阈值" in plain
    assert "0.6374 / 0.5900（default）" in plain


def test_generation_summary_prints_evidence_span_slice() -> None:
    report = _generation_report(
        by_question_type={"single_hop": _slice(1)},
        by_evidence_span={
            "multi_chunk": _slice(3),
            "cross_document": _slice(1),
        },
        by_hops={"1": _slice(4)},
    )
    plain = _render(generation_summary, report, False)

    assert "按证据跨度" in plain
    assert "multi_chunk     3 条  faith=0.500  correct=0.400  complete=0.300" in plain
    # 顺序与 L2 的 type → span → hops 一致。
    assert plain.index("按题型") < plain.index("按证据跨度") < plain.index("按推理跳数")


def test_generation_summary_tolerates_missing_slices() -> None:
    aggregate = dict(_GENERATION_REPORT["aggregate"])
    for key in ("by_question_type", "by_hops", "by_evidence_span"):
        del aggregate[key]

    buffer = io.StringIO()
    generation_summary(
        {"config": _GENERATION_REPORT["config"], "aggregate": aggregate},
        term.Console(buffer, enabled=False),
    )

    assert "按证据跨度" in buffer.getvalue()
