"""生成层（L3）评测：RAGAS 式的忠实度、相关性、正确性、完整性与拒答能力。

这里只做“度量 + 聚合”，不负责训练或调参。所有模型调用都经 :class:`Judge`，
它统一负责计数、缓存与 JSON 解析；测试可以注入假 client，因此不需要网络与 API key。

指标口径（全部按 0–1 计，越高越好）：

- ``faithfulness``：答案拆成原子陈述后按四档判定加权，``supported=1``、``partial=0.5``、
  ``unsupported/contradicted=0``；缺失判定按 0 计并单独上报（1 - 幻觉率）；
- ``answer_relevance``：由答案反推 3 个问题，其中与原问题同义的比例；
- ``answer_correctness``：与 ``reference_answer`` 比对后的 F0.5（惩罚“说错”重于“少说”）；
- ``completeness``：``key_points`` 中被答案明确覆盖的比例；
- ``context_recall``：``key_points`` 中被检索证据覆盖的比例（检索侧，RAGAS 同名指标）；
- ``context_precision``：逐条证据判定是否有用后的 rank-aware AP（RAGAS 口径）；
- 拒答：不可回答题是否拒答（``refusal_recall`` + Wilson 95% 区间），可回答题是否误拒
  （``false_abstention_rate``）。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from embeddings.bge_m3 import BgeM3EmbeddingProvider
from retrieval.hybrid import HybridRetriever, Thresholds
from term import make_console, reconfigure_utf8

from evaluation.retrieval import (
    DEFAULT_INDEX_DIR,
    DEFAULT_MANIFEST,
    DEFAULT_QUERIES,
    load_queries,
)
from evaluation.retrieval import DEFAULT_MODEL as DEFAULT_EMBEDDING_MODEL
from evaluation.thresholds import load_threshold_report

from . import prompts
from .answer import GeneratedAnswer, generate_answer
from .cache import ResponseCache
from .context import DEFAULT_MAX_CHARS, ContextBundle, judge_text
from .llm import DEFAULT_MODEL as DEFAULT_LLM_MODEL
from .llm import (
    DEFAULT_REASONING_MAX_OUTPUT_TOKENS,
    DEFAULT_TIMEOUT,
    WIRE_API_CHOICES,
    LlmConfig,
    LlmError,
    LlmRequestError,
    ResponsesClient,
    parse_json,
)

DEFAULT_CACHE_DIR = "data/gen-cache"
DEFAULT_OUT = "data/generation.json"
DEFAULT_METRICS: tuple[str, ...] = (
    "faithfulness",
    "relevance",
    "correctness",
    "completeness",
    "context_recall",
    "context_precision",
)


class JudgeParseError(RuntimeError):
    """judge 的输出不是可解析的 JSON；按可重试的度量失败处理。"""


@dataclass
class Judge:
    """统一的模型调用入口：只管“发出去 + 解析”，用量由 ``calls`` 统计。"""

    client: Any
    cache: ResponseCache | None = None
    effort: str | None = None
    calls: int = 0
    failures: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def ask(
        self, messages: Sequence[Mapping[str, str]], *, use_cache: bool = True
    ) -> str:
        with self._lock:
            self.calls += 1
        try:
            if self.cache is not None and use_cache:
                response = self.client.complete_cached(
                    messages, cache=self.cache, effort=self.effort
                )
            else:
                response = self.client.complete(messages, effort=self.effort)
        except LlmError:
            with self._lock:
                self.failures += 1
            raise
        return response.text

    def ask_json(
        self, messages: Sequence[Mapping[str, str]], *, use_cache: bool = True
    ) -> Any:
        text = self.ask(messages, use_cache=use_cache)
        try:
            return parse_json(text)
        except (LlmRequestError, ValueError, TypeError) as exc:
            with self._lock:
                self.failures += 1
            raise JudgeParseError(f"judge 输出不是 JSON：{text[:200]!r}") from exc


@dataclass(frozen=True)
class Faithfulness:
    """忠实度明细：加权分数 + 四档判定计数；``missing`` 是没有拿到判定的陈述数。"""

    score: float | None
    claims: int
    supported: int
    partial: int
    contradicted: int
    missing: int


@dataclass(frozen=True)
class Coverage:
    """覆盖类度量（完整性 / 上下文召回 / 上下文精度）的统一返回。"""

    score: float | None
    total: int
    missing: int


@dataclass(frozen=True)
class GenerationOutcome:
    """单条 query 的生成层结果；未被选中的度量保持 ``None``。"""

    query_id: str
    query: str
    question_type: str
    difficulty: Mapping[str, Any]
    requires_no_answer: bool
    state: str
    abstained: bool
    answer: str
    citations: tuple[int, ...]
    evidence_count: int
    citation_validity: float | None
    faithfulness: float | None
    claim_count: int
    supported_claims: int
    answer_relevance: float | None
    answer_correctness: float | None
    completeness: float | None
    context_recall: float | None
    context_precision: float | None
    reference_answer: str | None
    latency_ms: int | None
    partial_claims: int = 0
    contradicted_claims: int = 0
    missing_verdicts: int = 0
    missing_judgements: Mapping[str, int] = field(default_factory=dict)
    faithfulness_repeat: float | None = None
    faithfulness_gap: float | None = None
    truncated: bool = False
    generation_failed: bool = False
    errors: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        data = {
            "query_id": self.query_id,
            "query": self.query,
            "question_type": self.question_type,
            "difficulty": dict(self.difficulty),
            "requires_no_answer": self.requires_no_answer,
            "state": self.state,
            "abstained": self.abstained,
            "answer": self.answer,
            "citations": list(self.citations),
            "evidence_count": self.evidence_count,
            "citation_validity": self.citation_validity,
            "faithfulness": self.faithfulness,
            "claim_count": self.claim_count,
            "supported_claims": self.supported_claims,
            "answer_relevance": self.answer_relevance,
            "answer_correctness": self.answer_correctness,
            "completeness": self.completeness,
            "context_recall": self.context_recall,
            "context_precision": self.context_precision,
            "reference_answer": self.reference_answer,
            "latency_ms": self.latency_ms,
            "partial_claims": self.partial_claims,
            "contradicted_claims": self.contradicted_claims,
            "missing_verdicts": self.missing_verdicts,
            "missing_judgements": dict(self.missing_judgements),
            "faithfulness_repeat": self.faithfulness_repeat,
            "faithfulness_gap": self.faithfulness_gap,
            "truncated": self.truncated,
            "generation_failed": self.generation_failed,
            "errors": list(self.errors),
        }
        return data


_TRUE_TEXT = frozenset({"true", "t", "yes", "y", "1", "是"})
_FALSE_TEXT = frozenset({"false", "f", "no", "n", "0", "否"})
_VERDICT_SCORES = {
    "supported": 1.0,
    "partial": 0.5,
    "unsupported": 0.0,
    "contradicted": 0.0,
}


def _as_bool(value: Any, *, field_name: str) -> bool:
    """严格布尔解析：judge 返回字符串 ``"false"`` 时不能被当成真。"""

    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        token = value.strip().lower()
        if token in _TRUE_TEXT:
            return True
        if token in _FALSE_TEXT:
            return False
    raise JudgeParseError(f"{field_name} 必须是布尔值，实际是 {value!r}")


def _as_strings(value: Any) -> list[str]:
    """严格字符串数组：非字符串或空串直接报错，不静默丢弃。"""

    if not isinstance(value, (list, tuple)):
        raise JudgeParseError(f"期望字符串数组，实际是 {type(value).__name__}")
    items: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise JudgeParseError(f"第 {index} 项不是字符串：{item!r}")
        text = item.strip()
        if not text:
            raise JudgeParseError(f"第 {index} 项是空字符串")
        items.append(text)
    return items


def _index_of(item: Mapping[str, Any]) -> int | None:
    raw = item.get("index")
    if isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _verdict_flags(value: Any, total: int, *, key: str) -> tuple[list[bool], int]:
    """把 ``[{"index": 0, "covered": true}]`` 摊平成定长布尔数组。

    返回 ``(flags, missing)``：缺失或越界的条目按 False 计，并把缺失条数上报，
    不再静默吞掉；判定值用 :func:`_as_bool` 严格解析。
    """

    if not isinstance(value, (list, tuple)):
        raise JudgeParseError(f"期望判定数组，实际是 {type(value).__name__}")
    flags = [False] * total
    seen: set[int] = set()
    for item in value:
        if not isinstance(item, Mapping):
            raise JudgeParseError(f"判定项必须是对象，实际是 {type(item).__name__}")
        index = _index_of(item)
        if index is None or not 0 <= index < total:
            continue
        flags[index] = _as_bool(
            item.get(key), field_name=f"index={index} 的 {key}"
        )
        seen.add(index)
    return flags, total - len(seen)


def _verdict_scores(
    value: Any, total: int
) -> tuple[list[float | None], list[str], int]:
    """四档 verdict → 分数与标签；未知标签直接报错，缺失单独计数。"""

    if not isinstance(value, (list, tuple)):
        raise JudgeParseError(f"期望判定数组，实际是 {type(value).__name__}")
    scores: list[float | None] = [None] * total
    labels: list[str] = [""] * total
    seen: set[int] = set()
    for item in value:
        if not isinstance(item, Mapping):
            raise JudgeParseError(f"判定项必须是对象，实际是 {type(item).__name__}")
        index = _index_of(item)
        if index is None or not 0 <= index < total:
            continue
        label = str(item.get("verdict", "")).strip().lower()
        if label not in _VERDICT_SCORES:
            raise JudgeParseError(f"index={index} 的 verdict 未知：{label!r}")
        scores[index] = _VERDICT_SCORES[label]
        labels[index] = label
        seen.add(index)
    return scores, labels, total - len(seen)


def judge_faithfulness(
    judge: Judge,
    answer: str,
    context_text: str,
    *,
    use_cache: bool = True,
) -> Faithfulness:
    """四档忠实度明细；``use_cache=False`` 用于重复抽样，避免命中同一份缓存。"""

    claims = _as_strings(
        judge.ask_json(prompts.claim_messages(answer), use_cache=use_cache)
    )
    if not claims:
        return Faithfulness(None, 0, 0, 0, 0, 0)
    verdicts = judge.ask_json(
        prompts.verdict_messages(claims, context_text), use_cache=use_cache
    )
    scores, labels, missing = _verdict_scores(verdicts, len(claims))
    weighted = sum(score for score in scores if score is not None)
    return Faithfulness(
        score=weighted / len(claims),
        claims=len(claims),
        supported=labels.count("supported"),
        partial=labels.count("partial"),
        contradicted=labels.count("contradicted"),
        missing=missing,
    )


def judge_answer_relevance(judge: Judge, query: str, answer: str) -> float | None:
    questions = _as_strings(judge.ask_json(prompts.relevance_messages(answer)))[:3]
    if not questions:
        return None
    verdicts = judge.ask_json(prompts.question_match_messages(query, questions))
    flags, missing = _verdict_flags(verdicts, len(questions), key="same")
    if missing:
        raise JudgeParseError(
            f"same 判定缺失 {missing} / {len(questions)} 项，无法给出可靠比例"
        )
    return sum(flags) / len(questions)


def _fact_key(text: str) -> str:
    """事实去重键：judge_text 归一化后压空白、小写、去尾标点。"""

    cleaned = re.sub(r"\s+", " ", judge_text(text))
    return cleaned.strip().lower().rstrip("。．.!！?？,，;；")


def judge_answer_correctness(
    judge: Judge, query: str, reference: str, answer: str
) -> float | None:
    """参考答案 vs 候选答案的 F0.5（β=0.5，说错的惩罚重于漏说）。

    先按归一化文本去重；``matched`` 与 ``incorrect`` 冲突时以 ``incorrect`` 为准，
    与 ``missing`` 冲突时以 ``matched`` 为准。
    """

    data = judge.ask_json(prompts.correctness_messages(query, reference, answer))
    if not isinstance(data, Mapping):
        raise JudgeParseError("正确性输出必须是 JSON 对象")

    def _facts(key: str) -> dict[str, str]:
        items = data.get(key) or []
        return {_fact_key(text): text for text in _as_strings(items)}

    matched = _facts("matched")
    missing = _facts("missing")
    incorrect = _facts("incorrect")
    for key in list(matched):
        if key in incorrect:
            del matched[key]
        elif key in missing:
            del missing[key]
    m, n, i = len(matched), len(missing), len(incorrect)
    if m + n + i == 0:
        return None
    precision = m / (m + i) if m + i else 0.0
    recall = m / (m + n) if m + n else 0.0
    beta2 = 0.25
    denominator = beta2 * precision + recall
    if denominator == 0:
        return 0.0
    return (1 + beta2) * precision * recall / denominator


def judge_completeness(
    judge: Judge, key_points: Sequence[str], answer: str
) -> Coverage:
    points = [str(point).strip() for point in key_points if str(point).strip()]
    if not points:
        return Coverage(None, 0, 0)
    verdicts = judge.ask_json(prompts.completeness_messages(points, answer))
    flags, missing = _verdict_flags(verdicts, len(points), key="covered")
    return Coverage(sum(flags) / len(points), len(points), missing)


def judge_context_recall(
    judge: Judge, key_points: Sequence[str], context_text: str
) -> Coverage:
    points = [str(point).strip() for point in key_points if str(point).strip()]
    if not points:
        return Coverage(None, 0, 0)
    verdicts = judge.ask_json(prompts.coverage_messages(points, context_text))
    flags, missing = _verdict_flags(verdicts, len(points), key="covered")
    return Coverage(sum(flags) / len(points), len(points), missing)


def judge_context_precision(
    judge: Judge, query: str, bundle: ContextBundle
) -> Coverage:
    """一次批量调用判定全部证据是否有用，再算 rank-aware AP；无证据时返回 ``None``。

    口径与 RAGAS ``context_precision`` 对齐：有用证据越靠前得分越高，
    ``useful_total == 0`` 记 0 分，避免“检索全错但 AP 无定义”被当成通过。
    证据判定合并成一次 prompt（返回带 index 的数组），8–10 条证据只花 1 次调用；
    缺失的 index 计入 ``missing`` 并按 false 处理。
    """

    if not bundle.evidence:
        return Coverage(None, 0, 0)
    verdicts = judge.ask_json(
        prompts.evidence_usefulness_messages(
            query, [evidence.render() for evidence in bundle.evidence]
        )
    )
    useful, missing = _verdict_flags(verdicts, len(bundle.evidence), key="useful")
    hits = sum(useful)
    if hits == 0:
        return Coverage(0.0, len(useful), missing)
    total = 0.0
    for k, flag in enumerate(useful, start=1):
        if flag:
            total += sum(useful[:k]) / k
    return Coverage(total / hits, len(useful), missing)


def _citation_validity(citations: Sequence[int], evidence_count: int) -> float | None:
    if evidence_count <= 0:
        return None
    if not citations:
        return 0.0
    valid = sum(1 for citation in citations if 1 <= citation <= evidence_count)
    return valid / len(citations)


def _repeat_target(query_id: str) -> bool:
    """确定性抽取约 10% 的 query 做重复抽样（跨 --only/--limit 稳定）。"""

    digest = hashlib.sha1(query_id.encode("utf-8")).hexdigest()
    return int(digest[:8], 16) % 10 == 0


def _wilson(successes: int, total: int, z: float = 1.96) -> tuple[float, float] | None:
    """比例指标的 Wilson 95% 置信区间；小样本下比正态近似可靠。"""

    if total <= 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = (
        z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    )
    return (max(0.0, center - margin), min(1.0, center + margin))


def evaluate_generation_query(
    row: Mapping[str, Any],
    retriever: HybridRetriever,
    client: Any,
    *,
    judge: Judge | None = None,
    answer_cache: ResponseCache | None = None,
    metrics: Sequence[str] = DEFAULT_METRICS,
    k: int = 10,
    effort: str | None = None,
    max_records: int = 5,
    max_chunks: int = 2,
    max_chars: int = DEFAULT_MAX_CHARS,
    on_answer_delta: Callable[[str], None] | None = None,
) -> GenerationOutcome:
    """跑一条 query：检索 → 生成 → 逐项打 judge，单个度量失败只记错误不中断。

    生成阶段总是调用模型：检索闸门属于 L2，这里要测的是生成层本身——有没有证据
    都让模型作答，才能量出“会不会编”“会不会说不知道”这类工程指标。检索判
    no_answer 时证据为空，提示词里给“（无可用证据）”。

    ``on_answer_delta`` 非空时答案边生成边回调（终端流式显示）；生成阶段的
    网络/协议错误只记到 ``errors``，不让一条失败毁掉整批评测。
    """

    query = str(row["query"])
    requires_no_answer = bool(row.get("requires_no_answer"))
    errors: list[str] = []

    result = retriever.retrieve(query, limit=k, filters=row.get("filters"))
    state = str(getattr(result.state, "value", result.state))
    try:
        generated: GeneratedAnswer = generate_answer(
            query,
            result,
            client,
            cache=answer_cache,
            max_records=max_records,
            max_chunks=max_chunks,
            max_chars=max_chars,
            effort=effort,
            on_delta=on_answer_delta,
        )
    except LlmError as exc:
        return GenerationOutcome(
            query_id=str(row["query_id"]),
            query=query,
            question_type=str(row.get("question_type") or "unknown"),
            difficulty=dict(row.get("difficulty") or {}),
            requires_no_answer=requires_no_answer,
            state=state,
            # 生成失败既不是拒答也不是回答：单独标记，避免污染拒答类指标。
            abstained=False,
            answer="",
            citations=(),
            evidence_count=0,
            citation_validity=None,
            faithfulness=None,
            claim_count=0,
            supported_claims=0,
            answer_relevance=None,
            answer_correctness=None,
            completeness=None,
            context_recall=None,
            context_precision=None,
            reference_answer=(
                None
                if row.get("reference_answer") is None
                else str(row["reference_answer"])
            ),
            latency_ms=None,
            generation_failed=True,
            errors=(f"generate: {exc}",),
        )
    bundle = generated.context
    evidence_count = len(bundle.evidence)
    citations = tuple(generated.citations)

    faithfulness: float | None = None
    claim_count = 0
    supported_claims = 0
    partial_claims = 0
    contradicted_claims = 0
    missing_verdicts = 0
    faithfulness_repeat: float | None = None
    faithfulness_gap: float | None = None
    missing_judgements: dict[str, int] = {}
    relevance: float | None = None
    correctness: float | None = None
    completeness: float | None = None
    context_recall: float | None = None
    context_precision: float | None = None

    if judge is not None and not requires_no_answer and generated.abstained is False:
        key_points = [str(point) for point in (row.get("key_points") or [])]
        reference = row.get("reference_answer")
        # judge 统一看折叠掉 Markdown、去掉 [n] 引用编号的答案：语义与证据引用编号
        # 无关，但 buf[8]、chunks[0] 这类数组下标要保留。
        answer_plain = judge_text(generated.answer)

        def _faith_task() -> tuple[Faithfulness, Faithfulness | None, str | None]:
            primary = judge_faithfulness(judge, answer_plain, bundle.text)
            repeated = None
            repeat_error = None
            # 10% 子集二次采样：绕过缓存，测量 judge 自身的稳定性。
            if _repeat_target(str(row["query_id"])) and primary.score is not None:
                try:
                    repeated = judge_faithfulness(
                        judge, answer_plain, bundle.text, use_cache=False
                    )
                except (JudgeParseError, LlmError) as exc:
                    repeat_error = str(exc)
            return primary, repeated, repeat_error

        # 各指标互不依赖：并发执行，单条 query 的 judge 墙钟时间 ≈ 最慢的那一个指标。
        tasks: list[tuple[str, Callable[[], Any]]] = []
        if "faithfulness" in metrics:
            tasks.append(("faithfulness", _faith_task))
        if "relevance" in metrics:
            tasks.append(
                (
                    "relevance",
                    lambda: judge_answer_relevance(judge, query, answer_plain),
                )
            )
        if "correctness" in metrics and reference:
            tasks.append(
                (
                    "correctness",
                    lambda: judge_answer_correctness(
                        judge, query, judge_text(str(reference)), answer_plain
                    ),
                )
            )
        if "completeness" in metrics and key_points:
            tasks.append(
                (
                    "completeness",
                    lambda: judge_completeness(judge, key_points, answer_plain),
                )
            )
        if "context_recall" in metrics and key_points:
            tasks.append(
                (
                    "context_recall",
                    lambda: judge_context_recall(judge, key_points, bundle.text),
                )
            )
        if "context_precision" in metrics:
            tasks.append(
                (
                    "context_precision",
                    lambda: judge_context_precision(judge, query, bundle),
                )
            )

        results: dict[str, Any] = {}
        task_errors: dict[str, str] = {}
        if len(tasks) <= 1:
            for name, func in tasks:
                try:
                    results[name] = func()
                except (JudgeParseError, LlmError) as exc:
                    task_errors[name] = str(exc)
        else:
            with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
                futures = {pool.submit(func): name for name, func in tasks}
                for future in as_completed(futures):
                    name = futures[future]
                    try:
                        results[name] = future.result()
                    except (JudgeParseError, LlmError) as exc:
                        task_errors[name] = str(exc)
        for name, _ in tasks:
            if name in task_errors:
                errors.append(f"{name}: {task_errors[name]}")

        def _record(name: str, coverage: Coverage | None) -> float | None:
            if coverage is None:
                return None
            if coverage.missing:
                missing_judgements[name] = coverage.missing
            return coverage.score

        if "faithfulness" in results:
            judged_faith, repeated, repeat_error = results["faithfulness"]
            faithfulness = judged_faith.score
            claim_count = judged_faith.claims
            supported_claims = judged_faith.supported
            partial_claims = judged_faith.partial
            contradicted_claims = judged_faith.contradicted
            missing_verdicts = judged_faith.missing
            if missing_verdicts:
                missing_judgements["faithfulness"] = missing_verdicts
            if repeat_error is not None:
                errors.append(f"faithfulness-repeat: {repeat_error}")
            elif repeated is not None and repeated.score is not None:
                faithfulness_repeat = repeated.score
                faithfulness_gap = abs(faithfulness - repeated.score)
        if "relevance" in results:
            relevance = results["relevance"]
        if "correctness" in results:
            correctness = results["correctness"]
        if "completeness" in results:
            completeness = _record("completeness", results["completeness"])
        if "context_recall" in results:
            context_recall = _record("context_recall", results["context_recall"])
        if "context_precision" in results:
            context_precision = _record(
                "context_precision", results["context_precision"]
            )

    return GenerationOutcome(
        query_id=str(row["query_id"]),
        query=query,
        question_type=str(row.get("question_type") or "unknown"),
        difficulty=dict(row.get("difficulty") or {}),
        requires_no_answer=requires_no_answer,
        state=state,
        abstained=generated.abstained,
        answer=generated.answer,
        citations=citations,
        evidence_count=evidence_count,
        # 拒答不产出引用，按“不适用”处理，不把 0 分混进引用有效性均值。
        citation_validity=(
            None if generated.abstained else _citation_validity(citations, evidence_count)
        ),
        faithfulness=faithfulness,
        claim_count=claim_count,
        supported_claims=supported_claims,
        answer_relevance=relevance,
        answer_correctness=correctness,
        completeness=completeness,
        context_recall=context_recall,
        context_precision=context_precision,
        reference_answer=None if row.get("reference_answer") is None else str(row["reference_answer"]),
        latency_ms=generated.latency_ms,
        partial_claims=partial_claims,
        contradicted_claims=contradicted_claims,
        missing_verdicts=missing_verdicts,
        missing_judgements=missing_judgements,
        faithfulness_repeat=faithfulness_repeat,
        faithfulness_gap=faithfulness_gap,
        truncated=generated.truncated,
        errors=tuple(errors),
    )


def _mean(values: Sequence[float]) -> float | None:
    items = [value for value in values if value is not None]
    if not items:
        return None
    return sum(items) / len(items)


def _summary(outcomes: Sequence[GenerationOutcome]) -> dict[str, Any]:
    answerable = [item for item in outcomes if not item.requires_no_answer]
    no_answer = [item for item in outcomes if item.requires_no_answer]
    judged = [
        item
        for item in answerable
        if not item.abstained and item.faithfulness is not None
    ]
    # 生成失败是“无法判定”，既不算拒答也不算回答：从拒答率分母里剔除。
    refusal_base = [
        item for item in no_answer if not item.generation_failed
    ]
    answerable_base = [
        item for item in answerable if not item.generation_failed
    ]
    # 只认模型明确拒答；insufficient_evidence 是检索层灰区，不是生成行为。
    refusal_hits = sum(1 for item in refusal_base if item.abstained)
    false_hits = sum(1 for item in answerable_base if item.abstained)
    # grounded_rate / answered_with_citation 的分母同样要剔除生成失败：失败题没有
    # 答案与引用，留在分母里会拉低比例，留在分子里又会把“没答”算成 grounded。
    answered_base = [
        item for item in answerable_base if not item.abstained
    ]
    claims = sum(item.claim_count for item in judged)
    supported = sum(item.supported_claims for item in judged)
    partial = sum(item.partial_claims for item in judged)
    contradicted = sum(item.contradicted_claims for item in judged)
    missing_verdicts = sum(item.missing_verdicts for item in judged)
    repeat_gaps = [
        item.faithfulness_gap
        for item in outcomes
        if item.faithfulness_gap is not None
    ]
    missing_by_metric: dict[str, int] = {}
    for item in outcomes:
        for name, count in item.missing_judgements.items():
            missing_by_metric[name] = missing_by_metric.get(name, 0) + count
    return {
        "queries": len(outcomes),
        "answerable": len(answerable),
        "no_answer": len(no_answer),
        "abstained": sum(1 for item in outcomes if item.abstained),
        "refusal_recall": (
            refusal_hits / len(refusal_base) if refusal_base else None
        ),
        "refusal_recall_ci": _wilson(refusal_hits, len(refusal_base)),
        "false_abstention_rate": (
            false_hits / len(answerable_base) if answerable_base else None
        ),
        "false_abstention_rate_ci": _wilson(false_hits, len(answerable_base)),
        "grounded_rate": (
            sum(1 for item in answered_base if item.state == "grounded")
            / len(answered_base)
            if answered_base
            else None
        ),
        "faithfulness": _mean([item.faithfulness for item in outcomes]),
        "claims": claims,
        "supported_claims": supported,
        "partial_claims": partial,
        "contradicted_claims": contradicted,
        "missing_verdicts": missing_verdicts,
        "missing_verdict_rate": (missing_verdicts / claims if claims else None),
        "contradiction_rate": (contradicted / claims if claims else None),
        "faithfulness_repeat_queries": sum(
            1 for item in outcomes if item.faithfulness_repeat is not None
        ),
        "faithfulness_gap_mean": _mean(repeat_gaps),
        "faithfulness_gap_max": (max(repeat_gaps) if repeat_gaps else None),
        "missing_judgements": missing_by_metric,
        "missing_judgements_total": sum(missing_by_metric.values()),
        "answer_relevance": _mean([item.answer_relevance for item in outcomes]),
        "answer_correctness": _mean([item.answer_correctness for item in outcomes]),
        "completeness": _mean([item.completeness for item in outcomes]),
        "context_recall": _mean([item.context_recall for item in outcomes]),
        "context_precision": _mean([item.context_precision for item in outcomes]),
        "citation_validity": _mean(
            [item.citation_validity for item in answered_base]
        ),
        "answered_with_citation": (
            sum(1 for item in answered_base if item.citations)
            / len(answered_base)
            if answered_base
            else None
        ),
        "judge_failures": sum(
            len([error for error in item.errors if not error.startswith("generate:")])
            for item in outcomes
        ),
        # 生成失败单独计数：既不算 judge 失败，也不进拒答率分母。
        "generation_failed_count": sum(
            1 for item in outcomes if item.generation_failed
        ),
        "generation_failed_queries": [
            item.query_id for item in outcomes if item.generation_failed
        ],
        # 截断不算 judge/generate 失败：答案已参与判分，只是不完整，单独计数。
        "truncated_queries": [
            item.query_id for item in outcomes if item.truncated
        ],
        "truncated_count": sum(1 for item in outcomes if item.truncated),
        "failed_queries": [item.query_id for item in outcomes if item.errors],
        "mean_latency_ms": _mean(
            [float(item.latency_ms) for item in outcomes if item.latency_ms is not None]
        ),
    }


def _group_summary(
    outcomes: Sequence[GenerationOutcome], key_of: Callable[[GenerationOutcome], str]
) -> dict[str, dict[str, Any]]:
    groups: dict[str, list[GenerationOutcome]] = {}
    for item in outcomes:
        groups.setdefault(key_of(item), []).append(item)
    return {name: _summary(items) for name, items in sorted(groups.items())}


def aggregate_generation(outcomes: Sequence[GenerationOutcome]) -> dict[str, Any]:
    """整体聚合：均值、拒答能力，以及按题型 / 推理跳数的切片。"""

    summary = _summary(outcomes)
    summary["hallucination_rate"] = (
        None if summary["faithfulness"] is None else 1.0 - summary["faithfulness"]
    )
    summary["by_question_type"] = _group_summary(
        outcomes, lambda item: item.question_type
    )
    summary["by_hops"] = _group_summary(
        outcomes,
        lambda item: str(item.difficulty.get("hops", "unknown")),
    )
    summary["by_evidence_span"] = _group_summary(
        outcomes,
        lambda item: str(item.difficulty.get("evidence_span", "unknown")),
    )
    return summary


def _format_metric(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _format_ci(
    value: float | None, interval: tuple[float, float] | None
) -> str:
    if value is None:
        return "n/a"
    if interval is None:
        return f"{value:.3f}"
    low, high = interval
    return f"{value:.3f} [{low:.2f}, {high:.2f}]"


# 度量色阶：>=0.8 好、<0.6 差、中间注意。越低越好的度量先取 1-value 再套同一套阈值，
# 因此 幻觉率 = 1 - 忠实度 的颜色与忠实度严格镜像。
_METRIC_GOOD = 0.8
_METRIC_BAD = 0.6


def _metric_token(value: float | None, *, lower_is_better: bool = False) -> str:
    """按数值与方向挑语义色；``None``（n/a 或未判）走背景色。"""

    if value is None:
        return "muted"
    score = 1.0 - value if lower_is_better else value
    if score >= _METRIC_GOOD:
        return "ok"
    if score < _METRIC_BAD:
        return "error"
    return "warn"


def _print_summary(report: Mapping[str, Any], console: Any) -> None:
    summary = report["aggregate"]
    config = report["config"]

    def line(label: str, value: str, *, token: str = "muted") -> None:
        console.write_line(f"{label:<26}{console.paint(value, token)}")

    def slice_section(
        title: str,
        table: Mapping[str, Mapping[str, Any]],
        *,
        prefix: str = "",
        name_width: int = 14,
    ) -> None:
        """分切片小节：三节统一打 faith / correct / complete，避免各写一套列。"""

        console.write_line(console.paint(title, "label"))
        for name, group in table.items():
            console.write_line(
                f"  {prefix}{name:<{name_width}}{group['queries']:>3} 条  "
                f"faith={_format_metric(group['faithfulness'])}  "
                f"correct={_format_metric(group['answer_correctness'])}  "
                f"complete={_format_metric(group['completeness'])}"
            )

    console.write_line(console.paint("生成层评测（L3）", "accent"))
    line("模型", str(config["model"]))
    thresholds_info = config.get("thresholds")
    if thresholds_info:
        line(
            "三态阈值",
            f"{float(thresholds_info['answer']):.4f} / "
            f"{float(thresholds_info['weak']):.4f}"
            f"（{thresholds_info['source']}）",
        )
    line("题目数", str(summary["queries"]))
    line(
        "可回答 / 不可回答",
        f"{summary['answerable']} / {summary['no_answer']}",
    )
    line(
        "拒答召回",
        _format_ci(summary["refusal_recall"], summary["refusal_recall_ci"]),
        token=_metric_token(summary["refusal_recall"]),
    )
    line(
        "误拒率",
        _format_ci(
            summary["false_abstention_rate"], summary["false_abstention_rate_ci"]
        ),
        token=_metric_token(summary["false_abstention_rate"], lower_is_better=True),
    )
    console.write_line("")
    for label, value, lower_is_better in (
        ("忠实度 faithfulness", summary["faithfulness"], False),
        ("幻觉率", summary["hallucination_rate"], True),
        ("答案相关性", summary["answer_relevance"], False),
        ("答案正确性 F0.5", summary["answer_correctness"], False),
        ("完整性", summary["completeness"], False),
        ("上下文召回", summary["context_recall"], False),
        ("上下文精度 AP", summary["context_precision"], False),
        ("引用有效性", summary["citation_validity"], False),
    ):
        line(
            label,
            _format_metric(value),
            token=_metric_token(value, lower_is_better=lower_is_better),
        )
    contradiction = summary["contradiction_rate"]
    if contradiction is not None:
        token = "ok" if contradiction == 0 else "warn"
        if contradiction > 0.1:
            token = "error"
        line("矛盾陈述占比", _format_metric(contradiction), token=token)
    if summary["missing_verdicts"]:
        line(
            "缺失 verdict",
            f"{summary['missing_verdicts']} / {summary['claims']}"
            f"（{_format_metric(summary['missing_verdict_rate'])}）",
            token="warn",
        )
    if summary["missing_judgements_total"]:
        line(
            "覆盖类缺失判定",
            f"{summary['missing_judgements_total']} 条",
            token="warn",
        )
    if summary["faithfulness_repeat_queries"]:
        line(
            "重复抽样",
            f"{summary['faithfulness_repeat_queries']} 条  "
            f"gap mean={_format_metric(summary['faithfulness_gap_mean'])} "
            f"max={_format_metric(summary['faithfulness_gap_max'])}",
        )
    if summary["judge_failures"]:
        line(
            "judge 失败项",
            str(summary["judge_failures"]),
            token="error",
        )
    if summary.get("generation_failed_count"):
        line(
            "生成失败",
            f"{summary['generation_failed_count']} 条（已从拒答率分母剔除）",
            token="error",
        )
    if summary.get("truncated_count"):
        line(
            "输出截断",
            f"{summary['truncated_count']} 条（max_output_tokens）",
            token="warn",
        )
    console.write_line("")
    slice_section("按题型", summary.get("by_question_type") or {})
    slice_section("按证据跨度", summary.get("by_evidence_span") or {})
    slice_section("按推理跳数", summary.get("by_hops") or {}, prefix="hops=", name_width=8)
    if summary["failed_queries"]:
        console.write_line("")
        console.write_line(console.paint("judge 失败的 query", "warn"))
        for query_id in summary["failed_queries"]:
            console.write_line(f"  {query_id}")


def _resolve_thresholds(args: argparse.Namespace) -> tuple[Thresholds, str]:
    """三态阈值来源：CLI 显式 > 校准报告 > 运行时默认（与 L2 保持一致）。

    ``--thresholds`` 默认不再指向校准报告：集内校准值只用于对比实验（README 已
    注明不能当线上值），默认走 ``Thresholds()`` 才能与 ``evaluation.retrieval``
    的报告横向比较。实际取值与来源写进报告 ``config.thresholds``。
    """

    defaults = Thresholds()
    if args.answer_threshold is not None or args.weak_threshold is not None:
        return (
            Thresholds(
                answer=(
                    defaults.answer
                    if args.answer_threshold is None
                    else args.answer_threshold
                ),
                weak=(
                    defaults.weak
                    if args.weak_threshold is None
                    else args.weak_threshold
                ),
            ),
            "cli",
        )
    if args.thresholds:
        path = Path(args.thresholds)
        if path.exists():
            best = load_threshold_report(path).get("best") or {}
            if "answer" in best and "weak" in best:
                return (
                    Thresholds(
                        answer=float(best["answer"]), weak=float(best["weak"])
                    ),
                    "calibrated",
                )
    return defaults, "default"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="生成层（L3）评测：RAGAS 式忠实度、相关性、正确性、完整性与拒答能力"
    )
    parser.add_argument("--queries", default=str(DEFAULT_QUERIES))
    parser.add_argument("--index-dir", default=str(DEFAULT_INDEX_DIR))
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument(
        "--model",
        default=DEFAULT_LLM_MODEL,
        help="LLM 模型名（生成与 judge 共用）",
    )
    parser.add_argument(
        "--wire-api",
        choices=WIRE_API_CHOICES,
        default="auto",
        help="线协议；auto 让 deepseek* 走 chat，其余走 responses",
    )
    parser.add_argument(
        "--embedding-model",
        default=str(DEFAULT_EMBEDDING_MODEL),
        help="本地 bge-m3 模型目录",
    )
    parser.add_argument(
        "--thresholds",
        default="",
        help="校准报告路径；给了且含 best 才用集内校准阈值，否则用运行时默认",
    )
    parser.add_argument(
        "--answer-threshold",
        type=float,
        default=None,
        help="显式指定 grounded 阈值（优先于 --thresholds）",
    )
    parser.add_argument(
        "--weak-threshold",
        type=float,
        default=None,
        help="显式指定 weak 阈值（优先于 --thresholds）",
    )
    parser.add_argument("--k", type=int, default=10)
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument(
        "--metrics",
        default=",".join(DEFAULT_METRICS),
        help=f"逗号分隔，可选 {', '.join(DEFAULT_METRICS)}",
    )
    parser.add_argument("--limit", type=int, default=0, help="只跑前 N 条（0 表示全跑）")
    parser.add_argument("--only", default="", help="逗号分隔的 query_id，只跑这些")
    parser.add_argument("--cache", default=DEFAULT_CACHE_DIR)
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--effort", default=None, help="覆盖 reasoning effort，如 high/max")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="单次请求超时秒数；非流式 judge 等完整响应，默认 600",
    )
    parser.add_argument("--max-records", type=int, default=5)
    parser.add_argument("--max-chunks", type=int, default=2)
    parser.add_argument(
        "--max-chars",
        type=int,
        default=DEFAULT_MAX_CHARS,
        help="上下文字符预算（默认 12000）；6000 时 67%% 的题会截断证据",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=10,
        help="并发的 query 数（默认 10）；>1 时关闭逐 token 流式，每条完成即打印",
    )
    parser.add_argument("--sleep", type=float, default=0.0, help="每条 query 之间的间隔秒数（仅 --concurrency 1 生效）")
    parser.add_argument(
        "--no-stream",
        action="store_true",
        help="不逐 token 打印答案（--json 或并发 >1 时自动关闭）",
    )
    parser.add_argument(
        "--max-output-tokens",
        type=int,
        default=2048,
        help="非思考模式的输出上限",
    )
    parser.add_argument(
        "--reasoning-max-output-tokens",
        type=int,
        default=DEFAULT_REASONING_MAX_OUTPUT_TOKENS,
        help="思考模式的输出上限（reasoning token 也计入），默认 65536",
    )
    parser.add_argument("--out", default=DEFAULT_OUT, help="写 JSON 报告；给空串则不写")
    parser.add_argument("--json", action="store_true")
    return parser


def _run_concurrent(
    queries: Sequence[Mapping[str, Any]],
    worker: Callable[[Mapping[str, Any]], GenerationOutcome],
    *,
    max_workers: int,
    on_done: Callable[[int, int, GenerationOutcome], None] | None = None,
) -> list[GenerationOutcome]:
    """并发跑一批 query；返回值按输入顺序排列，``on_done`` 在完成时回调。"""

    results: list[GenerationOutcome | None] = [None] * len(queries)
    total = len(queries)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(worker, row): index for index, row in enumerate(queries)
        }
        for done, future in enumerate(as_completed(futures), start=1):
            index = futures[future]
            outcome = future.result()
            results[index] = outcome
            if on_done is not None:
                on_done(done, total, outcome)
    return [item for item in results if item is not None]


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    reconfigure_utf8(sys.stdout, sys.stderr)
    console = make_console(sys.stdout, enabled=False if args.json else None)

    metrics = tuple(
        item.strip() for item in args.metrics.split(",") if item.strip()
    )
    unknown = [item for item in metrics if item not in DEFAULT_METRICS]
    if unknown:
        console.write_line(
            console.paint(f"未知度量: {', '.join(unknown)}", "error")
        )
        return 2

    queries = load_queries(args.queries)
    if args.only:
        wanted = {item.strip() for item in args.only.split(",") if item.strip()}
        queries = [row for row in queries if row["query_id"] in wanted]
    if args.limit > 0:
        queries = queries[: args.limit]
    if not queries:
        console.write_line(console.paint("没有可跑的 query", "error"))
        return 2

    if args.concurrency < 1:
        console.write_line(console.paint("--concurrency 必须 >= 1", "error"))
        return 2

    # 先建 client：缺 API_KEY 时立刻失败，不必先加载 4G 模型。
    try:
        config = replace(
            LlmConfig.from_env(),
            model=args.model,
            wire_api=args.wire_api,
            max_output_tokens=args.max_output_tokens,
            reasoning_max_output_tokens=args.reasoning_max_output_tokens,
            timeout=args.timeout,
        )
        config.validate()
        client = ResponsesClient(config)
    except LlmError as exc:
        console.write_line(console.paint(str(exc), "error"))
        return 2

    cache = None if args.no_cache else ResponseCache(Path(args.cache))
    judge = Judge(client=client, cache=cache, effort=args.effort)
    thresholds, threshold_source = _resolve_thresholds(args)

    provider = BgeM3EmbeddingProvider(
        Path(args.embedding_model),
        max_length=args.max_length,
        threads=args.threads,
    )
    retriever = HybridRetriever(
        args.index_dir,
        args.manifest,
        provider,
        thresholds=thresholds,
    )
    if args.concurrency > 1:
        # 检索约 1s/条，串行化即可：避免 LanceDB/ONNX 在并发线程里的不确定性。
        retriever_lock = threading.Lock()
        raw_retriever = retriever

        class _LockedRetriever:
            def retrieve(self, *positional: Any, **kwargs: Any) -> Any:
                with retriever_lock:
                    return raw_retriever.retrieve(*positional, **kwargs)

        retriever = _LockedRetriever()  # type: ignore[assignment]

    outcomes: list[GenerationOutcome] = []
    started = time.monotonic()
    concurrent = args.concurrency > 1
    stream = not args.json and not args.no_stream and not concurrent

    def run_one(
        row: Mapping[str, Any],
        on_delta: Callable[[str], None] | None,
    ) -> GenerationOutcome:
        return evaluate_generation_query(
            row,
            retriever,
            client,
            judge=judge,
            answer_cache=cache,
            metrics=metrics,
            k=args.k,
            effort=args.effort,
            max_records=args.max_records,
            max_chunks=args.max_chunks,
            max_chars=args.max_chars,
            on_answer_delta=on_delta,
        )

    def report_outcome(
        position: int, outcome: GenerationOutcome, *, printed: bool
    ) -> None:
        if args.json:
            return
        if printed:
            console.write_line("")
        elif outcome.errors:
            console.write_line(console.paint("  生成失败", "error"))
        latency = (
            "n/a"
            if outcome.latency_ms is None
            else f"{outcome.latency_ms / 1000:.1f}s"
        )
        mark = (
            "generate-failed"
            if outcome.generation_failed
            else ("abstain" if outcome.abstained else outcome.state)
        )
        console.write_line(
            f"  {console.paint(mark, 'muted')} "
            f"faith={_format_metric(outcome.faithfulness)} "
            f"correct={_format_metric(outcome.answer_correctness)} "
            f"complete={_format_metric(outcome.completeness)} "
            f"ctx={_format_metric(outcome.context_recall)}"
            f"/{_format_metric(outcome.context_precision)} "
            f"cites={len(outcome.citations)} {latency}"
            + (
                console.paint(f"  errors={len(outcome.errors)}", "warn")
                if outcome.errors
                else ""
            )
            + (
                console.paint("  truncated", "warn")
                if outcome.truncated
                else ""
            ),
            flush=True,
        )
        for error in outcome.errors:
            console.write_line(
                console.paint(f"    ! {error}", "warn"), flush=True
            )

    if concurrent:
        # 并发时逐条流式交错没法读：每条完成由主线程整行打印，结果按输入顺序聚合。
        def _on_done(
            done: int, total: int, outcome: GenerationOutcome
        ) -> None:
            console.write_line(
                f"[{done}/{total}] "
                f"{console.paint(str(outcome.query_id), 'accent')}",
                flush=True,
            )
            report_outcome(done, outcome, printed=False)

        outcomes = _run_concurrent(
            queries,
            lambda row: run_one(row, None),
            max_workers=args.concurrency,
            on_done=None if args.json else _on_done,
        )
    else:
        for position, row in enumerate(queries, start=1):
            if not args.json:
                # 每条开始前先落标题并刷新：管道/重定向下也能实时看到进度。
                console.write_line(
                    f"[{position}/{len(queries)}] "
                    f"{console.paint(str(row['query_id']), 'accent')}",
                    flush=True,
                )

            printed = [False]

            def on_delta(chunk: str) -> None:
                if not stream or not chunk:
                    return
                if not printed[0]:
                    console.write("  ", flush=True)
                    printed[0] = True
                console.write(chunk, flush=True)

            outcome = run_one(row, on_delta if stream else None)
            outcomes.append(outcome)
            report_outcome(position, outcome, printed=printed[0])
            if args.sleep > 0 and position < len(queries):
                time.sleep(args.sleep)

    report = {
        "config": {
            "model": config.model,
            "wire_api": config.resolved_wire_api,
            "embedding_model": str(args.embedding_model),
            "base_url": config.base_url,
            "effort": args.effort or config.reasoning_effort,
            "queries": str(args.queries),
            "index_dir": str(args.index_dir),
            "manifest": str(args.manifest),
            "metrics": list(metrics),
            "k": args.k,
            "concurrency": args.concurrency,
            "max_records": args.max_records,
            "max_chunks": args.max_chunks,
            "max_chars": args.max_chars,
            "max_output_tokens": config.max_output_tokens,
            "reasoning_max_output_tokens": config.reasoning_max_output_tokens,
            "timeout": config.timeout,
            "thresholds": {
                "answer": thresholds.answer,
                "weak": thresholds.weak,
                "source": threshold_source,
            },
            "cache": None if cache is None else str(cache.directory),
            "elapsed_s": round(time.monotonic() - started, 1),
            "judge_calls": judge.calls,
            "judge_failures": judge.failures,
            "cache_stats": None if cache is None else cache.stats(),
        },
        "aggregate": aggregate_generation(outcomes),
        "queries": [outcome.to_dict() for outcome in outcomes],
    }

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    if args.json:
        console.write_line(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_summary(report, console)
        if args.out:
            console.write_line("")
            console.write_line(
                console.paint(f"报告已写入 {args.out}", "muted")
            )
    return 0
