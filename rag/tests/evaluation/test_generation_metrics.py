"""生成层 judge 指标的单测：全部用脚本化假 client，不发网络请求。"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from evaluation.generation import (
    Judge,
    JudgeParseError,
    judge_answer_correctness,
    judge_answer_relevance,
    judge_completeness,
    judge_context_precision,
    judge_context_recall,
    judge_faithfulness,
)
from evaluation.generation import prompts
from evaluation.generation.cache import ResponseCache
from evaluation.generation.context import ContextBundle, Evidence
from evaluation.generation.llm import LlmConfig, ResponsesClient


class ScriptedClient:
    """按 system 提示词整段匹配回复；未匹配即失败，避免测到错的模板。

    同一个 system 需要多次不同回复时，把值写成列表，按调用顺序弹出。
    """

    def __init__(self, responses: dict[str, str | list[str]]) -> None:
        self.responses = {
            key: list(value) if isinstance(value, list) else value
            for key, value in responses.items()
        }
        self.sent: list[list[dict[str, str]]] = []
        self.direct = 0
        self.cached = 0

    def _reply(self, messages: list[dict[str, str]]) -> SimpleNamespace:
        self.sent.append(list(messages))
        system = messages[0]["content"]
        value = self.responses.get(system)
        if value is None:
            raise AssertionError(f"未预期的 system 提示词: {system[:40]}")
        text = value.pop(0) if isinstance(value, list) else value
        return SimpleNamespace(
            text=text,
            usage={},
            latency_ms=7,
            model="fake-judge",
        )

    def complete(
        self, messages: list[dict[str, str]], *, effort: str | None = None
    ) -> SimpleNamespace:
        self.direct += 1
        return self._reply(messages)

    def complete_cached(
        self,
        messages: list[dict[str, str]],
        *,
        cache: object | None = None,
        effort: str | None = None,
    ) -> SimpleNamespace:
        self.cached += 1
        return self._reply(messages)


def _judge(**responses: str | list[str]) -> tuple[Judge, ScriptedClient]:
    client = ScriptedClient(
        {
            prompts.CLAIM_SYSTEM: responses.get("claims", "[]"),
            prompts.VERDICT_SYSTEM: responses.get("verdicts", "[]"),
            prompts.RELEVANCE_SYSTEM: responses.get("questions", "[]"),
            prompts.QUESTION_MATCH_SYSTEM: responses.get("matches", "[]"),
            prompts.CORRECTNESS_SYSTEM: responses.get(
                "correctness", '{"matched": [], "missing": [], "incorrect": []}'
            ),
            prompts.COMPLETENESS_SYSTEM: responses.get("completeness", "[]"),
            prompts.COVERAGE_SYSTEM: responses.get("coverage", "[]"),
            prompts.EVIDENCE_USEFULNESS_SYSTEM: responses.get(
                "usefulness", '[]'
            ),
        }
    )
    return Judge(client=client), client


def test_faithfulness_is_weighted_supported_claim_ratio() -> None:
    judge, client = _judge(
        claims='["栈溢出会覆盖返回地址", "canary 默认开启"]',
        verdicts='[{"index": 0, "verdict": "supported"}, {"index": 1, "verdict": "unsupported"}]',
    )

    faith = judge_faithfulness(judge, "答案 [1]", "证据正文")

    assert faith.score == pytest.approx(0.5)
    assert (faith.claims, faith.supported, faith.partial) == (2, 1, 0)
    assert (faith.contradicted, faith.missing) == (0, 0)
    assert len(client.sent) == 2


def test_faithfulness_counts_partial_as_half_and_contradicted_as_zero() -> None:
    judge, _ = _judge(
        claims='["a", "b", "c", "d"]',
        verdicts=(
            '[{"index": 0, "verdict": "supported"}, '
            '{"index": 1, "verdict": "partial"}, '
            '{"index": 2, "verdict": "unsupported"}, '
            '{"index": 3, "verdict": "contradicted"}]'
        ),
    )

    faith = judge_faithfulness(judge, "答案", "证据")

    assert faith.score == pytest.approx((1 + 0.5) / 4)
    assert (faith.supported, faith.partial, faith.contradicted) == (1, 1, 1)


def test_faithfulness_missing_verdict_is_counted_and_scored_zero() -> None:
    judge, _ = _judge(
        claims='["a", "b"]',
        verdicts='[{"index": 0, "verdict": "supported"}]',
    )

    faith = judge_faithfulness(judge, "答案", "证据")

    assert faith.score == pytest.approx(0.5)
    assert (faith.claims, faith.missing) == (2, 1)


def test_faithfulness_rejects_unknown_verdict_label() -> None:
    judge, _ = _judge(
        claims='["a"]',
        verdicts='[{"index": 0, "verdict": "probably"}]',
    )

    with pytest.raises(JudgeParseError):
        judge_faithfulness(judge, "答案", "证据")


def test_faithfulness_without_claims_is_not_applicable() -> None:
    judge, client = _judge(claims="[]")

    faith = judge_faithfulness(judge, "答案", "证据")

    assert (faith.score, faith.claims, faith.missing) == (None, 0, 0)
    assert len(client.sent) == 1


def test_faithfulness_rejects_non_string_claims() -> None:
    judge, _ = _judge(claims='["a", 2]')

    with pytest.raises(JudgeParseError):
        judge_faithfulness(judge, "答案", "证据")


def test_faithfulness_rejects_empty_claim() -> None:
    judge, _ = _judge(claims='["a", "   "]')

    with pytest.raises(JudgeParseError):
        judge_faithfulness(judge, "答案", "证据")


def test_answer_relevance_counts_matched_questions() -> None:
    judge, _ = _judge(
        questions='["问题A", "问题B", "问题C"]',
        matches='[{"index": 0, "same": true}, {"index": 1, "same": true}, {"index": 2, "same": false}]',
    )

    assert judge_answer_relevance(judge, "原问题", "答案") == pytest.approx(2 / 3)


def test_answer_relevance_parses_string_booleans_strictly() -> None:
    judge, _ = _judge(
        questions='["问题A", "问题B"]',
        matches='[{"index": 0, "same": "false"}, {"index": 1, "same": "true"}]',
    )

    assert judge_answer_relevance(judge, "原问题", "答案") == pytest.approx(0.5)


def test_answer_relevance_rejects_unparsable_same_value() -> None:
    judge, _ = _judge(
        questions='["问题A"]',
        matches='[{"index": 0, "same": "maybe"}]',
    )

    with pytest.raises(JudgeParseError):
        judge_answer_relevance(judge, "原问题", "答案")


def test_answer_relevance_ignores_extra_questions_beyond_three() -> None:
    judge, _ = _judge(
        questions='["A", "B", "C", "D"]',
        matches='[{"index": 0, "same": true}, {"index": 1, "same": false}, '
        '{"index": 2, "same": false}, {"index": 3, "same": true}]',
    )

    assert judge_answer_relevance(judge, "原问题", "答案") == pytest.approx(1 / 3)


def test_answer_relevance_rejects_missing_same_judgement() -> None:
    judge, _ = _judge(
        questions='["A", "B"]',
        matches='[{"index": 0, "same": true}]',
    )

    with pytest.raises(JudgeParseError, match="same 判定缺失"):
        judge_answer_relevance(judge, "原问题", "答案")


def test_question_match_prompt_counts_same_topic() -> None:
    """same 判“同主题/同问题”：同主题不同侧面也应算 same，prompt 里必须写清楚。"""

    from evaluation.generation import prompts

    assert "同一主题" in prompts.QUESTION_MATCH_SYSTEM
    assert "同主题或同问题都算 same" in prompts.QUESTION_MATCH_SYSTEM
    assert "粒度更细或更粗" in prompts.QUESTION_MATCH_SYSTEM


def test_answer_correctness_is_f05_over_deduplicated_facts() -> None:
    judge, _ = _judge(
        correctness=(
            '{"matched": ["a", "b", "c", "A"], "missing": [], '
            '"incorrect": ["d", "D"]}'
        ),
    )

    # 去重后 matched=3、incorrect=1 → P=0.75、R=1.0、F0.5≈0.7895
    assert judge_answer_correctness(
        judge, "问题", "参考答案", "候选答案"
    ) == pytest.approx(0.7894736842)


def test_answer_correctness_conflict_keeps_incorrect() -> None:
    judge, _ = _judge(
        correctness='{"matched": ["同一事实"], "missing": [], "incorrect": ["同一事实"]}',
    )

    assert judge_answer_correctness(judge, "问题", "参考答案", "候选答案") == 0.0


def test_answer_correctness_without_facts_is_not_applicable() -> None:
    judge, _ = _judge(correctness='{"matched": [], "missing": [], "incorrect": []}')

    assert judge_answer_correctness(judge, "问题", "参考答案", "候选答案") is None


def test_answer_correctness_rejects_non_string_facts() -> None:
    judge, _ = _judge(correctness='{"matched": [1], "missing": [], "incorrect": []}')

    with pytest.raises(JudgeParseError):
        judge_answer_correctness(judge, "问题", "参考答案", "候选答案")


def test_completeness_and_context_recall_use_their_own_prompts() -> None:
    judge, client = _judge(
        completeness='[{"index": 0, "covered": true}, {"index": 1, "covered": false}]',
        coverage='[{"index": 0, "covered": "true"}, {"index": 1, "covered": "false"}]',
    )
    points = ["要点一", "要点二"]

    completeness = judge_completeness(judge, points, "答案")
    recall = judge_context_recall(judge, points, "证据")

    assert (completeness.score, completeness.total, completeness.missing) == (0.5, 2, 0)
    assert (recall.score, recall.total, recall.missing) == (0.5, 2, 0)
    systems = [messages[0]["content"] for messages in client.sent]
    assert systems == [prompts.COMPLETENESS_SYSTEM, prompts.COVERAGE_SYSTEM]


def test_completeness_counts_missing_judgement() -> None:
    judge, _ = _judge(
        completeness='[{"index": 0, "covered": true}]',
    )

    coverage = judge_completeness(judge, ["要点一", "要点二"], "答案")

    assert coverage.score == pytest.approx(0.5)
    assert coverage.missing == 1


def _bundle(count: int) -> ContextBundle:
    evidence = tuple(
        Evidence(
            index=index + 1,
            record_id=f"r{index}",
            source_path="exp/pwn/pwn.jsonl",
            source_line=index + 1,
            kind="access",
            evidence_role="positive",
            name="示例",
            content="正文",
        )
        for index in range(count)
    )
    return ContextBundle(
        state="grounded",
        evidence=evidence,
        text="\n\n".join(item.render() for item in evidence),
    )


def test_context_precision_is_rank_aware_average_precision() -> None:
    judge, client = _judge(
        usefulness=(
            '[{"index": 0, "useful": true}, {"index": 1, "useful": false}, '
            '{"index": 2, "useful": true}]'
        ),
    )

    coverage = judge_context_precision(judge, "问题", _bundle(3))

    # 有用证据在第 1、3 位：AP = (1/1 + 2/3) / 2
    assert coverage.score == pytest.approx((1 + 2 / 3) / 2)
    assert coverage.total == 3
    assert coverage.missing == 0
    # 全部证据判定合并成一次批量调用
    assert len(client.sent) == 1


def test_context_precision_penalises_useful_evidence_late_in_the_list() -> None:
    judge, _ = _judge(
        usefulness=(
            '[{"index": 0, "useful": false}, {"index": 1, "useful": true}, '
            '{"index": 2, "useful": true}]'
        ),
    )

    coverage = judge_context_precision(judge, "问题", _bundle(3))

    assert coverage.score == pytest.approx((1 / 2 + 2 / 3) / 2)


def test_context_precision_without_useful_evidence_is_zero() -> None:
    judge, _ = _judge(
        usefulness='[{"index": 0, "useful": false}, {"index": 1, "useful": false}]'
    )

    assert judge_context_precision(judge, "问题", _bundle(2)).score == 0.0


def test_context_precision_counts_missing_usefulness_verdict() -> None:
    judge, _ = _judge(usefulness='[{"index": 0, "useful": true}]')

    coverage = judge_context_precision(judge, "问题", _bundle(2))

    assert coverage.score == pytest.approx(1.0)
    assert coverage.missing == 1


def test_context_precision_without_evidence_is_not_applicable() -> None:
    judge, client = _judge()

    coverage = judge_context_precision(judge, "问题", _bundle(0))

    assert (coverage.score, coverage.total) == (None, 0)
    assert client.sent == []


def test_judge_without_cache_calls_client_directly() -> None:
    judge, client = _judge(
        claims='["a"]',
        verdicts='[{"index": 0, "verdict": "supported"}]',
    )

    judge_faithfulness(judge, "答案", "证据")

    assert (client.cached, client.direct) == (0, 2)


def test_repeat_judge_call_bypasses_response_cache() -> None:
    judge, client = _judge(
        claims='["a"]',
        verdicts='[{"index": 0, "verdict": "supported"}]',
    )

    judge_faithfulness(judge, "答案", "证据", use_cache=False)

    assert (client.cached, client.direct) == (0, 2)


def test_judge_raises_parse_error_on_non_json_output() -> None:
    client = ScriptedClient({prompts.CLAIM_SYSTEM: "抱歉，我无法完成"})
    judge = Judge(client=client)

    with pytest.raises(JudgeParseError):
        judge.ask_json(prompts.claim_messages("答案"))
    assert judge.failures == 1


def test_judge_caches_repeated_requests(tmp_path: Path) -> None:
    calls: list[dict[str, object]] = []

    def transport(url: str, headers: dict[str, str], body: dict[str, object], timeout: float):
        calls.append(body)
        return {"output_text": "[]", "model": "fake"}

    config = LlmConfig(
        base_url="https://example.invalid/v1",
        model="fake-judge",
        api_key="test-key",
        reasoning_effort="high",
    )
    cache = ResponseCache(tmp_path / "cache")
    judge = Judge(client=ResponsesClient(config, transport=transport), cache=cache)
    messages = [{"role": "user", "content": "同一条请求"}]

    judge.ask(messages)
    judge.ask(messages)

    assert len(calls) == 1
    stats = cache.stats()
    assert (stats["hits"], stats["misses"], stats["entries"]) == (1, 1, 1)
