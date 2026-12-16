"""L2 检索评测：用固定 queries 与真实索引计算召回/排序指标。

这里只做“检索层”的评测，不生成答案；no-answer 用 top1 分数阈值近似判断。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

import term
from embeddings.bge_m3 import BgeM3EmbeddingProvider
from evaluation.thresholds import DEFAULT_REPORT as DEFAULT_THRESHOLDS
from evaluation.thresholds import load_threshold_report
from log import configure_logging, get_logger, log_operation
from retrieval.dense import DenseRetriever, RetrievedChunk
from retrieval.hybrid import HybridRetriever, Thresholds

logger = get_logger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QUERIES = REPO_ROOT / "rag" / "evaluation" / "queries.jsonl"
DEFAULT_INDEX_DIR = REPO_ROOT / "rag" / "data" / "lancedb"
DEFAULT_MANIFEST = REPO_ROOT / "rag" / "data" / "index_manifest.json"
DEFAULT_MODEL = REPO_ROOT / "rag" / "bge-m3"


def load_queries(path: str | Path) -> list[dict[str, Any]]:
    """读取 JSONL 查询集，保持文件顺序。"""

    return [
        json.loads(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def recall_at_k(ranked: Sequence[str], expected: Iterable[str], k: int) -> float:
    expected_set = set(expected)
    if not expected_set:
        return 0.0
    hits = expected_set.intersection(ranked[:k])
    return len(hits) / len(expected_set)


def precision_at_k(ranked: Sequence[str], expected: Iterable[str], k: int) -> float:
    if k <= 0:
        return 0.0
    expected_set = set(expected)
    return len(expected_set.intersection(ranked[:k])) / k


def hit_rate_at_k(ranked: Sequence[str], relevant: Iterable[str], k: int) -> float:
    """Top-k 里至少出现一个相关记录记 1，否则 0。"""

    if k <= 0:
        return 0.0
    return 1.0 if set(relevant).intersection(ranked[:k]) else 0.0


def reciprocal_rank(ranked: Sequence[str], expected: Iterable[str]) -> float:
    expected_set = set(expected)
    for index, record_id in enumerate(ranked, start=1):
        if record_id in expected_set:
            return 1.0 / index
    return 0.0


def ndcg_at_k(
    ranked: Sequence[str],
    expected: Iterable[str],
    k: int,
    *,
    grades: Mapping[str, int] | None = None,
) -> float:
    """nDCG@k。

    ``grades`` 给出三级增益（3=primary、2=等价、1=相关）时按 ``2**gain-1`` 折算，
    用于多标签查询；不给时退化为原来的二值增益，保持旧调用与旧报告可比。
    """

    if grades:
        dcg = sum(
            (2.0 ** grades[record_id] - 1.0) / math.log2(index + 2)
            for index, record_id in enumerate(ranked[:k])
            if record_id in grades
        )
        ideal_gains = sorted(grades.values(), reverse=True)[:k]
        ideal = sum(
            (2.0**gain - 1.0) / math.log2(index + 2)
            for index, gain in enumerate(ideal_gains)
        )
        return dcg / ideal if ideal else 0.0

    expected_set = set(expected)
    if not expected_set:
        return 0.0
    dcg = sum(
        1.0 / math.log2(index + 2)
        for index, record_id in enumerate(ranked[:k])
        if record_id in expected_set
    )
    ideal = sum(1.0 / math.log2(index + 2) for index in range(min(len(expected_set), k)))
    return dcg / ideal if ideal else 0.0


def relevance_grades(query: Mapping[str, Any]) -> dict[str, int]:
    """把一条 query 的三类记录 ID 折算成增益：primary=3、等价=2、相关=1。"""

    grades: dict[str, int] = {}
    for record_id in query.get("related_record_ids", []) or []:
        grades[str(record_id)] = 1
    for record_id in query.get("acceptable_record_ids", []) or []:
        grades[str(record_id)] = 2
    for record_id in query.get("expected_record_ids", []) or []:
        grades[str(record_id)] = 3
    return grades


def _unique_records(chunks: Sequence[RetrievedChunk], k: int) -> list[str]:
    """按 chunk 分数顺序取 record，保留每个 record 的首次出现。"""

    records: list[str] = []
    seen: set[str] = set()
    for chunk in chunks:
        if chunk.record_id in seen:
            continue
        seen.add(chunk.record_id)
        records.append(chunk.record_id)
        if len(records) >= k:
            break
    return records


def _citation_valid(chunk: RetrievedChunk, repo_root: Path) -> bool:
    """轻量来源校验：路径存在、行号在文件范围内、content 非空。"""

    if not chunk.source_path or not chunk.content:
        return False
    path = repo_root / chunk.source_path
    if not path.is_file():
        return False
    line_count = sum(1 for _ in path.open("r", encoding="utf-8", errors="replace"))
    return 1 <= chunk.source_line <= line_count


def _mean(values: Iterable[float | None]) -> float | None:
    present = [value for value in values if value is not None]
    return statistics.fmean(present) if present else None


def _queries_fingerprint(queries: Iterable[Mapping[str, Any]]) -> str:
    """查询集内容指纹：跨索引比较指标前，先确认两次跑的是同一批 query。"""

    digest = hashlib.sha256()
    for query in queries:
        digest.update(
            json.dumps(query, ensure_ascii=False, sort_keys=True).encode("utf-8")
        )
        digest.update(b"\n")
    return digest.hexdigest()


def _retriever_manifest(retriever: object) -> object:
    """取检索器背后的 manifest；混合检索器自己不带，挂在 dense 子检索器上。"""

    manifest = getattr(retriever, "manifest", None)
    if manifest is not None:
        return manifest
    return getattr(getattr(retriever, "dense", None), "manifest", None)


def _slice_metrics(outcomes: Sequence["QueryOutcome"]) -> dict[str, float | None]:
    """一组 query 的聚合指标；总体与分层切片共用同一套口径。"""

    answerable = [outcome for outcome in outcomes if not outcome.requires_no_answer]
    no_answer = [outcome for outcome in outcomes if outcome.requires_no_answer]
    return {
        "recall_at_k": _mean(outcome.metrics["recall_at_k"] for outcome in answerable),
        "precision_at_k": _mean(outcome.metrics["precision_at_k"] for outcome in answerable),
        "mrr": _mean(outcome.metrics["mrr"] for outcome in answerable),
        "ndcg_at_k": _mean(outcome.metrics["ndcg_at_k"] for outcome in answerable),
        "hit_rate_at_k": _mean(outcome.metrics["hit_rate_at_k"] for outcome in answerable),
        "primary_hit": _mean(outcome.metrics["primary_hit"] for outcome in answerable),
        "kind_recall": _mean(outcome.metrics["kind_recall"] for outcome in answerable),
        "chunk_recall": _mean(outcome.metrics["chunk_recall"] for outcome in answerable),
        "negative_leakage": _mean(
            outcome.metrics["negative_leakage"] for outcome in answerable
        ),
        "forbidden_leakage": _mean(
            outcome.metrics["forbidden_leakage"] for outcome in outcomes
        ),
        "citation_validity": _mean(
            outcome.metrics["citation_validity"] for outcome in outcomes
        ),
        "same_record_rate": _mean(
            outcome.metrics["same_record_rate"] for outcome in outcomes
        ),
        "no_answer_accuracy": _mean(
            outcome.metrics["no_answer_correct"] for outcome in no_answer
        ),
        "grounded_recall": _mean(
            outcome.metrics["grounded"] for outcome in answerable
        ),
        "insufficient_rate": _mean(
            outcome.metrics["insufficient"] for outcome in answerable
        ),
        "false_grounded_rate": _mean(
            outcome.metrics["grounded"] for outcome in no_answer
        ),
    }


def _hops_key(difficulty: object) -> str | None:
    if not isinstance(difficulty, Mapping):
        return None
    hops = difficulty.get("hops")
    return None if hops is None else str(hops)


def _group_metrics(
    outcomes: Sequence["QueryOutcome"],
    key_of: Callable[["QueryOutcome"], object],
) -> dict[str, dict[str, Any]]:
    """按某个维度分组后各自算指标；未知维度归到 ``unknown``。"""

    groups: dict[str, list[QueryOutcome]] = {}
    for outcome in outcomes:
        key = key_of(outcome)
        groups.setdefault("unknown" if key in (None, "") else str(key), []).append(outcome)

    report: dict[str, dict[str, Any]] = {}
    for key in sorted(groups):
        members = groups[key]
        report[key] = {
            "queries": len(members),
            "answerable": sum(1 for item in members if not item.requires_no_answer),
            "no_answer": sum(1 for item in members if item.requires_no_answer),
            **_slice_metrics(members),
        }
    return report


@dataclass(frozen=True)
class QueryOutcome:
    """单条 query 的检索结果与指标。"""

    query_id: str
    query: str
    requires_no_answer: bool
    ranked_record_ids: tuple[str, ...]
    ranked_chunk_ids: tuple[str, ...]
    top_score: float
    metrics: dict[str, float | None]
    diagnostics: dict[str, Any]
    state: str | None = None


def evaluate_query(
    retriever: DenseRetriever | HybridRetriever,
    query: Mapping[str, Any],
    *,
    k: int = 10,
    candidate_limit: int = 100,
    no_answer_threshold: float | None = None,
    repo_root: Path = REPO_ROOT,
) -> QueryOutcome:
    """跑一条 query，返回排序结果和指标。"""

    filters = dict(query.get("filters") or {})
    state: str | None = None
    hybrid_diagnostics: dict[str, Any] = {}
    if isinstance(retriever, HybridRetriever):
        result = retriever.retrieve(
            str(query["query"]),
            limit=k,
            filters=filters or None,
        )
        chunks = [item.chunk for item in result.chunks]
        top_chunks = chunks[:k]
        ranked_records = [record.record_id for record in result.records[:k]]
        top_score = result.records[0].score if result.records else 0.0
        state = result.state.value
        hybrid_diagnostics = {
            "top_confidence": result.diagnostics.get("top_confidence", 0.0),
            "top_exact_name": result.diagnostics.get("top_exact_name", False),
        }
    else:
        chunks = retriever.search(
            str(query["query"]),
            limit=candidate_limit,
            filters=filters or None,
        )
        top_chunks = chunks[:k]
        ranked_records = _unique_records(chunks, k)
        top_score = top_chunks[0].score if top_chunks else 0.0
    expected_records = [str(item) for item in query.get("expected_record_ids", [])]
    expected_chunks = [str(item) for item in query.get("expected_chunk_ids", [])]
    expected_kinds = {str(item) for item in query.get("expected_kinds", [])}
    forbidden_records = {str(item) for item in query.get("forbidden_record_ids", [])}
    requires_no_answer = bool(query.get("requires_no_answer", False))

    # 多标签：primary 与等价/相关记录都算命中，排序质量再用三级增益区分。
    grades = relevance_grades(query)
    relevant_records = list(grades)

    actual_kinds = {chunk.kind for chunk in top_chunks}
    kind_recall = (
        len(expected_kinds.intersection(actual_kinds)) / len(expected_kinds)
        if expected_kinds
        else None
    )
    chunk_recall = (
        len(set(expected_chunks).intersection(chunk.chunk_id for chunk in top_chunks))
        / len(set(expected_chunks))
        if expected_chunks
        else None
    )

    negative_chunks = [chunk for chunk in top_chunks if chunk.evidence_role == "negative"]
    negative_leakage = None
    if not requires_no_answer and "fail" not in expected_kinds:
        negative_leakage = len(negative_chunks) / len(top_chunks) if top_chunks else 0.0

    forbidden_hits = [record_id for record_id in ranked_records if record_id in forbidden_records]
    forbidden_leakage = (
        len(forbidden_hits) / len(ranked_records)
        if forbidden_records and ranked_records
        else None
    )

    citation_validity = (
        sum(_citation_valid(chunk, repo_root) for chunk in top_chunks) / len(top_chunks)
        if top_chunks
        else 0.0
    )
    same_record_rate = len({chunk.record_id for chunk in top_chunks}) / len(top_chunks) if top_chunks else 0.0

    no_answer_correct = None
    if requires_no_answer:
        if state is not None:
            no_answer_correct = state != "grounded"
        elif no_answer_threshold is not None:
            no_answer_correct = top_score < no_answer_threshold

    metrics: dict[str, float | None] = {
        "recall_at_k": None if requires_no_answer else recall_at_k(ranked_records, relevant_records, k),
        "precision_at_k": None if requires_no_answer else precision_at_k(ranked_records, relevant_records, k),
        "mrr": None if requires_no_answer else reciprocal_rank(ranked_records, relevant_records),
        "ndcg_at_k": None if requires_no_answer else ndcg_at_k(ranked_records, relevant_records, k, grades=grades),
        "hit_rate_at_k": None if requires_no_answer else hit_rate_at_k(ranked_records, relevant_records, k),
        "primary_hit": (
            None
            if requires_no_answer
            else (1.0 if set(expected_records).intersection(ranked_records[:k]) else 0.0)
        ),
        "kind_recall": None if requires_no_answer else kind_recall,
        "chunk_recall": None if requires_no_answer else chunk_recall,
        "negative_leakage": negative_leakage,
        "forbidden_leakage": forbidden_leakage,
        "citation_validity": citation_validity,
        "same_record_rate": same_record_rate,
        "no_answer_correct": no_answer_correct,
        "grounded": (state == "grounded") if state is not None else None,
        "insufficient": (
            state == "insufficient_evidence" if state is not None else None
        ),
    }

    diagnostics = {
        "filters": filters,
        "question_type": query.get("question_type"),
        "difficulty": query.get("difficulty"),
        "candidate_count": len(chunks),
        "expected_record_ids": expected_records,
        "relevant_record_ids": relevant_records,
        "expected_chunk_ids": expected_chunks,
        "expected_kinds": sorted(expected_kinds),
        "missing_records": sorted(set(expected_records) - set(ranked_records)),
        "unexpected_records": [rid for rid in ranked_records if rid not in set(relevant_records)][:5],
        "forbidden_record_ids": sorted(forbidden_records),
        "forbidden_hits": forbidden_hits,
        "top_score": top_score,
        "top_kinds": [chunk.kind for chunk in top_chunks],
        "negative_chunks": len(negative_chunks),
        "state": state,
        **hybrid_diagnostics,
    }

    return QueryOutcome(
        query_id=str(query["query_id"]),
        query=str(query["query"]),
        requires_no_answer=requires_no_answer,
        ranked_record_ids=tuple(ranked_records),
        ranked_chunk_ids=tuple(chunk.chunk_id for chunk in top_chunks),
        top_score=top_score,
        metrics=metrics,
        diagnostics=diagnostics,
        state=state,
    )


@log_operation("evaluation.retrieval")
def evaluate_queries(
    retriever: DenseRetriever | HybridRetriever,
    queries: Sequence[Mapping[str, Any]],
    *,
    k: int = 10,
    candidate_limit: int = 100,
    no_answer_threshold: float | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """跑完整评测集，返回逐条结果与聚合指标。"""

    outcomes = [
        evaluate_query(
            retriever,
            query,
            k=k,
            candidate_limit=candidate_limit,
            no_answer_threshold=no_answer_threshold,
            repo_root=repo_root,
        )
        for query in queries
    ]
    answerable = [outcome for outcome in outcomes if not outcome.requires_no_answer]
    no_answer = [outcome for outcome in outcomes if outcome.requires_no_answer]

    # 数据集规模记录下来：指标同比时，先确认两轮评测跑的是同一个 query 集。
    logger.info(
        "event=evaluation.retrieval.dataset retriever=%s query_count=%d "
        "answerable=%d no_answer=%d k=%d candidate_limit=%d",
        type(retriever).__name__,
        len(outcomes),
        len(answerable),
        len(no_answer),
        k,
        candidate_limit,
    )

    aggregate = _slice_metrics(outcomes)

    return {
        "k": k,
        "candidate_limit": candidate_limit,
        "query_count": len(outcomes),
        "answerable_count": len(answerable),
        "no_answer_count": len(no_answer),
        "no_answer_threshold": no_answer_threshold,
        "index_hash": getattr(_retriever_manifest(retriever), "index_hash", None),
        "queries_sha256": _queries_fingerprint(queries),
        "aggregate": aggregate,
        "by_question_type": _group_metrics(
            outcomes, lambda outcome: outcome.diagnostics.get("question_type")
        ),
        "by_difficulty": {
            "evidence_span": _group_metrics(
                outcomes,
                lambda outcome: (outcome.diagnostics.get("difficulty") or {}).get(
                    "evidence_span"
                ),
            ),
            "hops": _group_metrics(
                outcomes,
                lambda outcome: _hops_key(outcome.diagnostics.get("difficulty")),
            ),
        },
        "queries": [
            {
                "query_id": outcome.query_id,
                "query": outcome.query,
                "requires_no_answer": outcome.requires_no_answer,
                "top_score": outcome.top_score,
                "state": outcome.state,
                "ranked_record_ids": list(outcome.ranked_record_ids),
                "ranked_chunk_ids": list(outcome.ranked_chunk_ids),
                "metrics": outcome.metrics,
                "diagnostics": outcome.diagnostics,
            }
            for outcome in outcomes
        ],
    }


def _print_summary(report: Mapping[str, Any], console: term.Console | None = None) -> None:
    console = term.make_console(sys.stdout) if console is None else console
    aggregate = report["aggregate"]

    def line(pairs: Sequence[tuple[str, object, str]]) -> None:
        console.write_line(
            " ".join(
                f"{console.paint(label, 'label')}={console.paint(str(value), token)}"
                for label, value, token in pairs
            )
        )

    def fmt(value: object) -> str:
        return "n/a" if value is None else f"{float(value):.3f}"

    def metric(label: str, key: str, token: str = "number") -> tuple[str, object, str]:
        return label, fmt(aggregate[key]), token

    line(
        [
            ("queries", report["query_count"], "number"),
            ("answerable", report["answerable_count"], "number"),
            ("no_answer", report["no_answer_count"], "number"),
            ("k", report["k"], "number"),
        ]
    )
    line(
        [
            metric("Recall@k", "recall_at_k"),
            metric("MRR", "mrr"),
            metric("nDCG@k", "ndcg_at_k"),
            metric("P@k", "precision_at_k"),
        ]
    )

    def leakage(key: str) -> str:
        return "error" if (aggregate[key] or 0) > 0 else "number"

    line(
        [
            metric("kind_recall", "kind_recall"),
            metric("chunk_recall", "chunk_recall"),
            metric("negative_leakage", "negative_leakage", leakage("negative_leakage")),
            metric("forbidden_leakage", "forbidden_leakage", leakage("forbidden_leakage")),
            metric("citation", "citation_validity"),
            metric("same_record", "same_record_rate"),
        ]
    )
    line(
        [
            metric("no_answer_accuracy", "no_answer_accuracy"),
            metric("grounded_recall", "grounded_recall"),
            metric("insufficient_rate", "insufficient_rate"),
            metric("false_grounded", "false_grounded_rate"),
        ]
    )
    line(
        [
            metric("HitRate@k", "hit_rate_at_k"),
            metric("primary_hit", "primary_hit"),
        ]
    )

    def slice_line(title: str, table: Mapping[str, Mapping[str, Any]]) -> None:
        for key in sorted(table):
            entry = table[key]
            count = entry.get("queries")
            values = " ".join(
                [
                    f"{console.paint('n', 'label')}={count}",
                    *(
                        f"{console.paint(label, 'label')}={fmt(entry.get(field))}"
                        for label, field in (
                            ("Recall", "recall_at_k"),
                            ("MRR", "mrr"),
                            ("nDCG", "ndcg_at_k"),
                        )
                    ),
                ]
            )
            console.write_line(
                f"{console.paint('切片', 'label')} {title}={console.paint(key, 'accent')} {values}"
            )

    slice_line("type", report.get("by_question_type") or {})
    slice_line("span", (report.get("by_difficulty") or {}).get("evidence_span") or {})
    slice_line("hops", (report.get("by_difficulty") or {}).get("hops") or {})


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate dense/hybrid retrieval on the CTF corpus")
    parser.add_argument("--queries", default=str(DEFAULT_QUERIES))
    parser.add_argument("--index-dir", default=str(DEFAULT_INDEX_DIR))
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--model", default=str(DEFAULT_MODEL))
    parser.add_argument("--retriever", choices=("dense", "hybrid"), default="hybrid")
    parser.add_argument("--k", type=int, default=10)
    parser.add_argument("--candidate-limit", type=int, default=50)
    parser.add_argument("--no-answer-threshold", type=float, default=0.6374)
    parser.add_argument("--answer-threshold", type=float, default=0.6374)
    parser.add_argument("--weak-threshold", type=float, default=0.5900)
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument(
        "--compare-thresholds",
        nargs="?",
        const=str(DEFAULT_THRESHOLDS),
        default=None,
        help="同时跑一遍 thresholds.json 里的校准阈值，用于和当前阈值并排对比",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    # 评测同样走集中日志：耗时与数据集规模写文件，指标仍走 stdout。
    configure_logging()
    provider = BgeM3EmbeddingProvider(
        args.model,
        max_length=args.max_length,
        threads=args.threads,
    )
    queries = load_queries(args.queries)
    retriever = _build_retriever(
        args,
        provider,
        Thresholds(answer=args.answer_threshold, weak=args.weak_threshold),
    )
    report = evaluate_queries(
        retriever,
        queries,
        k=args.k,
        candidate_limit=args.candidate_limit,
        no_answer_threshold=args.no_answer_threshold,
    )

    calibrated: dict[str, Any] | None = None
    calibration: dict[str, Any] | None = None
    if args.compare_thresholds and args.retriever == "hybrid":
        calibration = load_threshold_report(args.compare_thresholds)
        best = calibration["best"]
        calibrated = evaluate_queries(
            _build_retriever(
                args,
                provider,
                Thresholds(answer=best["answer"], weak=best["weak"]),
            ),
            queries,
            k=args.k,
            candidate_limit=args.candidate_limit,
            no_answer_threshold=best["answer"],
        )

    if args.json:
        payload = dict(report)
        if calibrated is not None:
            payload["calibrated"] = {
                "thresholds": calibration["best"],
                "aggregate": calibrated["aggregate"],
                "queries": calibrated["queries"],
            }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    console = term.make_console(sys.stdout)
    _print_summary(report, console)
    if calibrated is not None and calibration is not None:
        console.write_line(
            console.paint(
                f"当前阈值 answer={args.answer_threshold} weak={args.weak_threshold}",
                "label",
            )
        )
        best = calibration["best"]
        console.write_line(
            console.paint(
                f"校准阈值 answer={best['answer']} weak={best['weak']} "
                f"bacc={best['balanced_accuracy']}",
                "ok",
            )
        )
        _print_summary(calibrated, console)
    for item in report["queries"]:
        is_no_answer = item["requires_no_answer"]
        mark = "NOANSWER" if is_no_answer else "OK"
        top = f"{item['top_score']:.3f}"
        console.write_line(
            f"[{console.paint(mark, 'warn' if is_no_answer else 'ok')}] "
            f"{console.paint(item['query_id'], 'accent')}: {item['query']} "
            f"{console.paint('top', 'label')}={console.paint(top, 'muted')}"
        )
    return 0


def _build_retriever(
    args: argparse.Namespace,
    provider: BgeM3EmbeddingProvider,
    thresholds: Thresholds,
) -> DenseRetriever | HybridRetriever:
    if args.retriever == "hybrid":
        return HybridRetriever(
            args.index_dir,
            args.manifest,
            provider,
            candidate_limit=args.candidate_limit,
            thresholds=thresholds,
        )
    return DenseRetriever(args.index_dir, args.manifest, provider)


if __name__ == "__main__":
    raise SystemExit(main())