"""生成层评测的端到端测试：小索引 + 脚本化假 LLM，不加载模型、不发网络请求。"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import json

import pytest

from evaluation.generation import (
    DEFAULT_METRICS,
    GenerationOutcome,
    Judge,
    aggregate_generation,
    evaluate_generation_query,
)
from evaluation.generation import prompts
from evaluation.generation import metrics as metrics_module
from retrieval.hybrid import HybridRetriever, Thresholds
from support import build_tiny_index

ANSWER_TEXT = "ROP 链可用 one_gadget 收紧 [1]，canary 先泄露 [2]。"


class AnsweringClient:
    """对 ANSWER 与各类 judge 提示词给出固定回复，并记录实际发过的 system 提示词。"""

    def __init__(self, overrides: dict[str, str] | None = None) -> None:
        base = {
            prompts.ANSWER_SYSTEM: ANSWER_TEXT,
            prompts.CLAIM_SYSTEM: '["ROP 链可用 one_gadget 收紧", "canary 先泄露"]',
            prompts.VERDICT_SYSTEM: (
                '[{"index": 0, "verdict": "supported"}, '
                '{"index": 1, "verdict": "unsupported"}]'
            ),
            prompts.RELEVANCE_SYSTEM: '["问题A", "问题B", "问题C"]',
            prompts.QUESTION_MATCH_SYSTEM: (
                '[{"index": 0, "same": true}, {"index": 1, "same": false}, '
                '{"index": 2, "same": true}]'
            ),
            prompts.CORRECTNESS_SYSTEM: (
                '{"matched": ["a", "b"], "missing": ["c"], "incorrect": ["d"]}'
            ),
            prompts.COMPLETENESS_SYSTEM: (
                '[{"index": 0, "covered": true}, {"index": 1, "covered": false}]'
            ),
            prompts.COVERAGE_SYSTEM: (
                '[{"index": 0, "covered": true}, {"index": 1, "covered": true}]'
            ),
            prompts.EVIDENCE_USEFULNESS_SYSTEM: '[{"index": 0, "useful": true}]',
        }
        if overrides:
            base.update(overrides)
        self.responses = base
        self.sent: list[str] = []
        self.payloads: list[list[dict[str, str]]] = []

    def _reply(self, messages: list[dict[str, str]]) -> SimpleNamespace:
        system = messages[0]["content"]
        self.sent.append(system)
        self.payloads.append([dict(message) for message in messages])
        if system not in self.responses:
            raise AssertionError(f"未预期的 system 提示词: {system[:40]}")
        return SimpleNamespace(
            text=self.responses[system],
            usage={"output_tokens": 12},
            latency_ms=5,
            model="fake-llm",
        )

    def complete(self, messages: list[dict[str, str]], *, effort: str | None = None):
        return self._reply(messages)

    def complete_cached(
        self,
        messages: list[dict[str, str]],
        *,
        cache: Any | None = None,
        effort: str | None = None,
    ):
        return self._reply(messages)

    @property
    def calls(self) -> int:
        return len(self.sent)


def _retriever(
    tmp_path: Path, *, thresholds: Thresholds = Thresholds(answer=0.0, weak=0.0)
) -> HybridRetriever:
    index_dir, manifest_path, provider = build_tiny_index(tmp_path)
    return HybridRetriever(
        index_dir, manifest_path, provider, thresholds=thresholds
    )


def _row(query_id: str = "q-rop", *, requires_no_answer: bool = False) -> dict[str, Any]:
    return {
        "query_id": query_id,
        "query": "ROP 怎么利用",
        "question_type": "single_hop" if not requires_no_answer else "unanswerable",
        "difficulty": {
            "evidence_span": "none" if requires_no_answer else "single_chunk",
            "hops": 0 if requires_no_answer else 1,
            "ambiguity": "clear",
            "distractor_density": "low",
        },
        "requires_no_answer": requires_no_answer,
        "expected_record_ids": ["exp:pwn:demo"],
        "key_points": ["要点一", "要点二"],
        "reference_answer": "参考答案：先用 canary 泄露，再 one_gadget 收紧。",
    }


def test_evaluate_generation_query_scores_every_metric(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    client = AnsweringClient()

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        judge=Judge(client=client),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.state == "grounded"
    assert outcome.abstained is False
    assert outcome.evidence_count == 1
    assert outcome.citations == (1, 2)
    assert outcome.citation_validity == 0.5
    assert outcome.faithfulness == 0.5
    assert (outcome.claim_count, outcome.supported_claims) == (2, 1)
    assert outcome.answer_relevance == pytest.approx(2 / 3)
    assert outcome.answer_correctness == pytest.approx(2 / 3)
    assert outcome.completeness == 0.5
    assert outcome.context_recall == 1.0
    assert outcome.context_precision == 1.0
    assert outcome.errors == ()
    assert (outcome.partial_claims, outcome.contradicted_claims) == (0, 0)
    assert outcome.missing_verdicts == 0
    assert client.calls == 9  # 1 次作答 + 8 次 judge（忠实度 2 次）


def test_evaluate_generation_query_reruns_sampled_faithfulness(
    tmp_path: Path,
) -> None:
    retriever = _retriever(tmp_path)
    client = AnsweringClient()
    query_id = next(
        f"q{index}" for index in range(100) if metrics_module._repeat_target(f"q{index}")
    )

    outcome = evaluate_generation_query(
        _row(query_id),
        retriever,
        client,
        judge=Judge(client=client),
        metrics=("faithfulness",),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.faithfulness == 0.5
    assert outcome.faithfulness_repeat == 0.5
    assert outcome.faithfulness_gap == 0.0
    # 1 次作答 + 初次判定 2 次 + 二次采样 2 次
    assert client.calls == 5


def test_repeat_sampling_uses_same_normalized_answer(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    markdown_answer = "**ROP 链可用 `one_gadget` 收紧** [1]，canary 先泄露 [2]。"
    client = AnsweringClient({prompts.ANSWER_SYSTEM: markdown_answer})
    query_id = next(
        f"q{index}" for index in range(100) if metrics_module._repeat_target(f"q{index}")
    )

    outcome = evaluate_generation_query(
        _row(query_id),
        retriever,
        client,
        judge=Judge(client=client),
        metrics=("faithfulness",),
        max_records=1,
        max_chunks=1,
    )

    claim_payloads = [
        payload
        for payload in client.payloads
        if payload[0]["content"] == prompts.CLAIM_SYSTEM
    ]
    assert len(claim_payloads) == 2
    assert claim_payloads[0] == claim_payloads[1]
    user_text = claim_payloads[0][1]["content"]
    assert "**" not in user_text
    assert "`" not in user_text
    # 只改判分输入：报告里的答案仍是模型原文。
    assert outcome.answer == markdown_answer


def test_evaluate_generation_query_skips_repeat_for_other_queries(
    tmp_path: Path,
) -> None:
    retriever = _retriever(tmp_path)
    client = AnsweringClient()

    outcome = evaluate_generation_query(
        _row("q-rop"),
        retriever,
        client,
        judge=Judge(client=client),
        metrics=("faithfulness",),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.faithfulness_repeat is None
    assert outcome.faithfulness_gap is None
    assert client.calls == 3


def test_evaluate_generation_query_reports_missing_verdicts(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    client = AnsweringClient(
        {prompts.VERDICT_SYSTEM: '[{"index": 0, "verdict": "supported"}]'}
    )

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        judge=Judge(client=client),
        metrics=("faithfulness",),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.faithfulness == 0.5
    assert outcome.missing_verdicts == 1
    assert outcome.missing_judgements == {"faithfulness": 1}


def test_conditional_abstain_wording_is_not_treated_as_refusal(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    client = AnsweringClient(
        {prompts.ANSWER_SYSTEM: "证据不足时先确认 libc 版本 [1]。"}
    )

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        judge=Judge(client=client),
        metrics=(),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.abstained is False
    assert outcome.answer == "证据不足时先确认 libc 版本 [1]。"


def test_refusal_with_advice_is_scored_as_answer(tmp_path: Path) -> None:
    """带可执行建议的负向回答不应计入误拒，也不该被清空。"""

    retriever = _retriever(tmp_path)
    client = AnsweringClient(
        {prompts.ANSWER_SYSTEM: "证据不足，建议检查 /proc/self/maps。"}
    )

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        judge=Judge(client=client),
        metrics=(),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.abstained is False
    assert outcome.answer == "证据不足，建议检查 /proc/self/maps。"
    summary = aggregate_generation([outcome])
    assert summary["false_abstention_rate"] == 0.0


def test_evaluate_generation_query_records_judge_failure(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    client = AnsweringClient({prompts.COMPLETENESS_SYSTEM: "抱歉，无法判断"})

    outcome = evaluate_generation_query(_row(), retriever, client, judge=Judge(client=client))

    assert outcome.completeness is None
    assert outcome.faithfulness == 0.5
    assert len(outcome.errors) == 1
    assert outcome.errors[0].startswith("completeness:")


def test_truncated_answer_is_marked_and_still_scored(tmp_path: Path) -> None:
    """截断不是失败：照常判分，但 outcome/summary 都要能认出来。"""

    from types import SimpleNamespace

    retriever = _retriever(tmp_path)
    client = AnsweringClient()

    original = client.complete_cached

    def truncated_complete_cached(messages, *, cache=None, effort=None):
        response = original(messages, cache=cache, effort=effort)
        return SimpleNamespace(
            text=response.text,
            usage=response.usage,
            latency_ms=response.latency_ms,
            model=response.model,
            truncated=True,
        )

    client.complete_cached = truncated_complete_cached

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        judge=Judge(client=client),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.truncated is True
    assert outcome.errors == ()
    assert outcome.faithfulness == 0.5
    summary = aggregate_generation([outcome])
    assert summary["truncated_count"] == 1
    assert summary["truncated_queries"] == ["q-rop"]
    assert summary["failed_queries"] == []


def test_evaluate_generation_query_always_calls_model(tmp_path: Path) -> None:
    """检索判 no_answer 也照样调模型：拒答与否由生成层自己决定。"""

    retriever = _retriever(tmp_path, thresholds=Thresholds(answer=1.2, weak=1.1))
    client = AnsweringClient({prompts.ANSWER_SYSTEM: "NO_ANSWER"})

    outcome = evaluate_generation_query(
        _row(requires_no_answer=True), retriever, client, judge=Judge(client=client)
    )

    assert outcome.state == "no_answer"
    assert outcome.abstained is True
    assert outcome.answer == ""
    assert outcome.faithfulness is None
    assert outcome.citation_validity is None
    assert client.calls == 1


def test_metrics_selection_limits_judge_calls(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    client = AnsweringClient()

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        judge=Judge(client=client),
        metrics=("completeness",),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.completeness == 0.5
    assert outcome.faithfulness is None
    assert outcome.answer_correctness is None
    assert client.calls == 2


def test_aggregate_generation_reports_refusal_and_slices(tmp_path: Path) -> None:
    grounded = _retriever(tmp_path / "indexed")
    abstaining = _retriever(
        tmp_path / "abstain", thresholds=Thresholds(answer=1.2, weak=1.1)
    )
    client = AnsweringClient()
    refusing = AnsweringClient({prompts.ANSWER_SYSTEM: "NO_ANSWER"})

    outcomes = [
        evaluate_generation_query(
            _row(), grounded, client, judge=Judge(client=client), max_records=1, max_chunks=1
        ),
        evaluate_generation_query(
            _row("q-refuse", requires_no_answer=True),
            abstaining,
            refusing,
            judge=Judge(client=refusing),
        ),
    ]
    summary = aggregate_generation(outcomes)

    assert summary["queries"] == 2
    assert (summary["answerable"], summary["no_answer"]) == (1, 1)
    assert summary["refusal_recall"] == 1.0
    assert summary["false_abstention_rate"] == 0.0
    assert summary["faithfulness"] == 0.5
    assert summary["hallucination_rate"] == 0.5
    assert summary["answer_correctness"] == pytest.approx(2 / 3)
    assert summary["completeness"] == 0.5
    assert summary["citation_validity"] == 0.5
    assert summary["grounded_rate"] == 1.0
    assert summary["failed_queries"] == []
    assert summary["partial_claims"] == 0
    assert summary["contradicted_claims"] == 0
    assert summary["missing_verdicts"] == 0
    assert summary["missing_judgements_total"] == 0
    assert summary["refusal_recall_ci"][0] < summary["refusal_recall_ci"][1]
    assert summary["false_abstention_rate_ci"][1] < 1.0
    assert summary["faithfulness_repeat_queries"] == 0
    assert summary["by_question_type"]["single_hop"]["queries"] == 1
    assert summary["by_question_type"]["unanswerable"]["queries"] == 1
    assert summary["by_hops"]["1"]["queries"] == 1
    assert summary["by_hops"]["0"]["queries"] == 1
    assert summary["by_evidence_span"]["single_chunk"]["queries"] == 1
    assert summary["by_evidence_span"]["none"]["queries"] == 1
    assert DEFAULT_METRICS[0] == "faithfulness"


def test_judge_prompts_receive_plain_answer_text(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    markdown_answer = "**canary** 先泄露 [1]，再用 `one_gadget` 收紧 [2]。"
    client = AnsweringClient({prompts.ANSWER_SYSTEM: markdown_answer})

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        judge=Judge(client=client),
        max_records=1,
        max_chunks=1,
    )

    assert outcome.answer == markdown_answer
    by_system = {
        messages[0]["content"]: messages[-1]["content"] for messages in client.payloads
    }
    for system in (
        prompts.CLAIM_SYSTEM,
        prompts.CORRECTNESS_SYSTEM,
        prompts.COMPLETENESS_SYSTEM,
    ):
        content = by_system[system]
        assert "**" not in content
        assert "`" not in content
    assert "one_gadget" in by_system[prompts.CLAIM_SYSTEM]


def test_judge_inputs_drop_citation_markers(tmp_path: Path) -> None:
    """judge 看不到 [n]，但参考答案里的数组下标原样保留。"""

    retriever = _retriever(tmp_path)
    client = AnsweringClient(
        {prompts.ANSWER_SYSTEM: "ROP 链可用 one_gadget 收紧 [1]，canary 先泄露 [2]。"}
    )
    row = {
        **_row(),
        "reference_answer": "用 one_gadget 收紧，canary 先泄露；unlink 后 chunks[0] 被改写。",
    }

    evaluate_generation_query(
        row,
        retriever,
        client,
        judge=Judge(client=client),
        max_records=1,
        max_chunks=1,
    )

    by_system = {
        messages[0]["content"]: messages[-1]["content"] for messages in client.payloads
    }
    for system in (
        prompts.CLAIM_SYSTEM,
        prompts.CORRECTNESS_SYSTEM,
        prompts.COMPLETENESS_SYSTEM,
    ):
        content = by_system[system]
        assert "[1]" not in content
        assert "[2]" not in content
        assert "one_gadget" in content
    assert "chunks[0]" in by_system[prompts.CORRECTNESS_SYSTEM]


def test_correctness_reference_keeps_angle_brackets(tmp_path: Path) -> None:
    """参考答案里的 <abi>/<pkg> 是技术占位符，归一化不能掉词。"""

    retriever = _retriever(tmp_path)
    client = AnsweringClient()
    row = {
        **_row(),
        "reference_answer": "类文件位于 lib/<abi>/ 下，导出名是 <pkg>。",
    }

    evaluate_generation_query(
        row,
        retriever,
        client,
        judge=Judge(client=client),
        metrics=("correctness",),
        max_records=1,
        max_chunks=1,
    )

    correctness_user = next(
        messages[-1]["content"]
        for messages in client.payloads
        if messages[0]["content"] == prompts.CORRECTNESS_SYSTEM
    )
    assert "lib/<abi>/" in correctness_user
    assert "<pkg>" in correctness_user


class _FailingClient:
    """生成阶段直接抛错，用来验证“失败”不被当成拒答。"""

    def stream(self, messages, *, cache=None, effort=None, on_delta=None):
        from evaluation.generation.llm import LlmRequestError

        raise LlmRequestError("boom", retryable=False)

    def complete_cached(self, messages, *, cache=None, effort=None):
        from evaluation.generation.llm import LlmRequestError

        raise LlmRequestError("boom", retryable=False)

    def complete(self, messages, *, effort=None):
        from evaluation.generation.llm import LlmRequestError

        raise LlmRequestError("boom", retryable=False)


def test_generation_failure_is_excluded_from_refusal_rates(tmp_path: Path) -> None:
    """一条失败 + 一条真拒答 + 一条正常作答：失败题不进分母，也不算 judge 失败。"""

    abstaining = _retriever(
        tmp_path / "abstain", thresholds=Thresholds(answer=1.2, weak=1.1)
    )
    grounded = _retriever(tmp_path / "grounded")

    outcomes = [
        evaluate_generation_query(
            _row("q-fail"),
            grounded,
            _FailingClient(),
            metrics=(),
            max_records=1,
            max_chunks=1,
        ),
        # 检索判 no_answer 不再早拒，拒答必须由模型自己给出。
        evaluate_generation_query(
            _row("q-refuse", requires_no_answer=True),
            abstaining,
            AnsweringClient({prompts.ANSWER_SYSTEM: "NO_ANSWER"}),
            metrics=(),
        ),
        evaluate_generation_query(
            _row("q-ok"),
            grounded,
            AnsweringClient(),
            metrics=(),
            max_records=1,
            max_chunks=1,
        ),
    ]
    summary = aggregate_generation(outcomes)

    assert summary["generation_failed_count"] == 1
    assert summary["generation_failed_queries"] == ["q-fail"]
    # no-answer 只有 1 条可判定，且它确实拒答 → 1.0；失败题被剔除。
    assert summary["refusal_recall"] == 1.0
    assert summary["false_abstention_rate"] == 0.0
    assert summary["judge_failures"] == 0
    assert summary["failed_queries"] == ["q-fail"]


def test_generation_failure_is_excluded_from_grounded_and_citation_rates() -> None:
    """失败题既不算 grounded，也不进 answered_with_citation 的分母。"""

    from dataclasses import replace

    ok = replace(
        _outcome("q-ok", requires_no_answer=False, state="insufficient_evidence"),
        citations=(1,),
    )
    failed = replace(
        _outcome("q-fail", requires_no_answer=False, state="grounded"),
        generation_failed=True,
        answer="",
        latency_ms=None,
        errors=("generate: boom",),
    )

    summary = aggregate_generation([ok, failed])

    assert summary["generation_failed_count"] == 1
    # 失败题的检索状态是 grounded，但没答过，不能算 grounded；q-ok 是 insufficient。
    assert summary["grounded_rate"] == 0.0
    assert summary["answered_with_citation"] == 1.0


def test_failure_only_batch_reports_undefined_refusal_rate(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)

    outcomes = [
        evaluate_generation_query(
            _row("q-1"), retriever, _FailingClient(), metrics=(),
            max_records=1, max_chunks=1,
        ),
        evaluate_generation_query(
            _row("q-2", requires_no_answer=True), retriever, _FailingClient(),
            metrics=(),
        ),
    ]
    summary = aggregate_generation(outcomes)

    assert summary["generation_failed_count"] == 2
    assert summary["refusal_recall"] is None
    assert summary["false_abstention_rate"] is None
    assert summary["abstained"] == 0


def _outcome(
    query_id: str,
    *,
    requires_no_answer: bool,
    state: str = "grounded",
    abstained: bool = False,
) -> GenerationOutcome:
    return GenerationOutcome(
        query_id=query_id,
        query="q",
        question_type="unanswerable" if requires_no_answer else "single_hop",
        difficulty={},
        requires_no_answer=requires_no_answer,
        state=state,
        abstained=abstained,
        answer="" if abstained else "a",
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
        reference_answer=None,
        latency_ms=1,
    )


def test_refusal_recall_ignores_insufficient_state() -> None:
    """insufficient 是检索层灰区，不算模型拒答；只看显式 abstain。"""

    insufficient = _outcome(
        "n1", requires_no_answer=True, state="insufficient_evidence"
    )
    abstained = _outcome(
        "n2", requires_no_answer=True, state="no_answer", abstained=True
    )

    summary = aggregate_generation([insufficient, abstained])

    assert summary["refusal_recall"] == 0.5
    # 误拒率同样只看明确的 abstained。
    assert summary["false_abstention_rate"] is None


def test_resolve_thresholds_prefers_cli_then_calibration(
    tmp_path: Path,
) -> None:
    from argparse import Namespace
    from evaluation.generation.metrics import _resolve_thresholds

    calibrated_path = tmp_path / "thresholds.json"
    calibrated_path.write_text(
        json.dumps({"best": {"answer": 0.62, "weak": 0.57}, "overlap": {}}),
        encoding="utf-8",
    )

    cli, source = _resolve_thresholds(
        Namespace(answer_threshold=0.7, weak_threshold=None, thresholds=str(calibrated_path))
    )
    assert source == "cli"
    assert (cli.answer, cli.weak) == (0.7, Thresholds().weak)

    calibrated, source = _resolve_thresholds(
        Namespace(answer_threshold=None, weak_threshold=None, thresholds=str(calibrated_path))
    )
    assert source == "calibrated"
    assert (calibrated.answer, calibrated.weak) == (0.62, 0.57)

    default, source = _resolve_thresholds(
        Namespace(answer_threshold=None, weak_threshold=None, thresholds="")
    )
    assert source == "default"
    assert (default.answer, default.weak) == (
        Thresholds().answer,
        Thresholds().weak,
    )
