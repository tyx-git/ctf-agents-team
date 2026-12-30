"""线协议：auto 解析、Chat Completions 请求体、正文提取与流式。"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from evaluation.generation.llm import (
    DEFAULT_MODEL,
    LlmConfig,
    LlmConfigError,
    LlmRequestError,
    ResponsesClient,
    extract_chat_text,
    resolve_wire_api,
)

MESSAGES = [{"role": "user", "content": "q"}]
# 显式钉住走 chat 的模型：DEFAULT_MODEL 会随评测目标调整，协议测试不该跟着变。
CHAT_MODEL = "deepseek-v4-pro"


def _chat_payload(text: str = "你好") -> dict[str, Any]:
    return {
        "model": DEFAULT_MODEL,
        "choices": [{"message": {"content": text, "reasoning_content": "思考过程"}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7},
    }


def _collect_stream(events: list[dict[str, Any]]) -> tuple[Any, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []

    def transport(
        url: str, headers: dict[str, str], body: dict[str, Any], timeout: float
    ) -> Iterator[dict[str, Any]]:
        calls.append({"url": url, "body": body})
        return iter(events)

    return transport, calls


# ---------------------------------------------------------------------------
# auto 解析与端点
# ---------------------------------------------------------------------------


def test_resolve_wire_api_prefers_chat_for_deepseek() -> None:
    assert resolve_wire_api("deepseek-v4.1-flash-1214") == "chat"
    assert resolve_wire_api("  DeepSeek-V4-Pro  ") == "chat"
    assert resolve_wire_api("gpt-6.1-sol") == "responses"
    assert resolve_wire_api("deepseek-v4-pro", "responses") == "responses"
    assert resolve_wire_api("gpt-6.1-sol", "chat") == "chat"


def test_resolve_wire_api_rejects_unknown_mode() -> None:
    with pytest.raises(LlmConfigError, match="wire_api 只能是"):
        resolve_wire_api("deepseek-v4-pro", "sse")


def test_endpoint_follows_resolved_wire_api() -> None:
    chat = LlmConfig(api_key="k", base_url="https://relay.test/v1/", model=CHAT_MODEL)
    responses = LlmConfig(api_key="k", base_url="https://relay.test/v1/", model="gpt-6.1-sol")

    assert chat.endpoint == "https://relay.test/v1/chat/completions"
    assert responses.endpoint == "https://relay.test/v1/responses"


# ---------------------------------------------------------------------------
# Chat Completions 协议
# ---------------------------------------------------------------------------


def test_chat_complete_body_matches_deepseek_contract() -> None:
    calls: list[dict[str, Any]] = []

    def transport(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float):
        calls.append({"url": url, "headers": headers, "body": body})
        return _chat_payload("hi")

    response = ResponsesClient(LlmConfig(api_key="k", model=CHAT_MODEL), transport=transport).complete(MESSAGES)

    assert calls[0]["url"].endswith("/chat/completions")
    body = calls[0]["body"]
    assert body["messages"] == [{"role": "user", "content": "q"}]
    assert body["max_tokens"] == 65536
    assert body["reasoning_effort"] == "high"
    assert body["thinking"] == {"type": "enabled"}
    assert "input" not in body and "reasoning" not in body
    assert response.text == "hi"
    assert response.usage == {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}


def test_chat_complete_effort_none_disables_thinking() -> None:
    calls: list[dict[str, Any]] = []

    def transport(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float):
        calls.append(body)
        return _chat_payload()

    ResponsesClient(LlmConfig(api_key="k", model=CHAT_MODEL), transport=transport).complete(
        MESSAGES, effort="none"
    )

    assert calls[0]["reasoning_effort"] == "none"
    assert "thinking" not in calls[0]
    assert calls[0]["max_tokens"] == 2048


def test_responses_wire_uses_reasoning_budget_when_thinking() -> None:
    calls: list[dict[str, Any]] = []

    def transport(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float):
        calls.append(body)
        return {"output_text": "ok", "model": "step-5-preview"}

    client = ResponsesClient(LlmConfig(api_key="k", model="step-5-preview"), transport=transport)
    client.complete(MESSAGES)
    client.complete(MESSAGES, effort="none")

    assert calls[0]["max_output_tokens"] == 65536
    assert calls[1]["max_output_tokens"] == 2048


def test_responses_wire_reasoning_budget_is_configurable() -> None:
    calls: list[dict[str, Any]] = []

    def transport(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float):
        calls.append(body)
        return {"output_text": "ok", "model": "step-5-preview"}

    config = LlmConfig(
        api_key="k", model="step-5-preview", reasoning_max_output_tokens=32768
    )
    ResponsesClient(config, transport=transport).complete(MESSAGES)

    assert calls[0]["max_output_tokens"] == 32768


def test_complete_reports_truncated_empty_text_diagnostically() -> None:
    payload = {
        "status": "incomplete",
        "incomplete_details": {"reason": "max_output_tokens"},
        "output": [{"type": "reasoning", "summary": []}],
        "model": "step-5-preview",
    }

    with pytest.raises(LlmRequestError, match="思考 token 吃满") as excinfo:
        ResponsesClient(
            LlmConfig(api_key="k", model="step-5-preview"), transport=lambda *a: payload
        ).complete(MESSAGES)

    assert excinfo.value.code == "truncated"
    assert excinfo.value.retryable is False


def test_chat_complete_reports_truncated_empty_text_diagnostically() -> None:
    payload = {
        "choices": [
            {"message": {"content": "", "reasoning_content": "只有思考"}, "finish_reason": "length"}
        ],
    }

    with pytest.raises(LlmRequestError, match="思考 token 吃满"):
        ResponsesClient(
            LlmConfig(api_key="k", model=CHAT_MODEL), transport=lambda *a: payload
        ).complete(MESSAGES)


def test_chat_complete_requires_content() -> None:
    empty = {"choices": [{"message": {"reasoning_content": "只有思考"}}]}

    with pytest.raises(LlmRequestError, match="没有文本"):
        ResponsesClient(
            LlmConfig(api_key="k", model=CHAT_MODEL), transport=lambda *a: empty
        ).complete(MESSAGES)


def test_extract_chat_text_joins_content_parts() -> None:
    payload = {
        "choices": [
            {
                "message": {
                    "content": [
                        {"type": "text", "text": "第一段"},
                        {"type": "text", "text": "第二段"},
                    ]
                }
            }
        ]
    }

    assert extract_chat_text(payload) == "第一段第二段"


def test_responses_wire_keeps_input_shape() -> None:
    calls: list[dict[str, Any]] = []

    def transport(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float):
        calls.append(body)
        return {"output_text": "ok", "model": "gpt-6.1-sol"}

    ResponsesClient(LlmConfig(api_key="k", model="gpt-6.1-sol"), transport=transport).complete(
        MESSAGES
    )

    assert isinstance(calls[0]["input"], list)
    assert calls[0]["reasoning"] == {"effort": "high"}
    assert "messages" not in calls[0]


# ---------------------------------------------------------------------------
# 输出截断
# ---------------------------------------------------------------------------


def test_complete_flags_incomplete_responses_as_truncated() -> None:
    payload = {
        "status": "incomplete",
        "incomplete_details": {"reason": "max_output_tokens"},
        "output_text": "半截答案",
        "model": "gpt-6.1-sol",
    }

    response = ResponsesClient(
        LlmConfig(api_key="k", model="gpt-6.1-sol"), transport=lambda *a: payload
    ).complete(MESSAGES)

    assert response.text == "半截答案"
    assert response.truncated is True


def test_complete_flags_chat_finish_reason_length() -> None:
    payload = {
        "choices": [{"message": {"content": "半截"}, "finish_reason": "length"}],
    }

    response = ResponsesClient(
        LlmConfig(api_key="k", model=CHAT_MODEL), transport=lambda *a: payload
    ).complete(MESSAGES)

    assert response.text == "半截"
    assert response.truncated is True


def test_complete_marks_normal_answers_as_not_truncated() -> None:
    response = ResponsesClient(
        LlmConfig(api_key="k", model=CHAT_MODEL), transport=lambda *a: _chat_payload("完整")
    ).complete(MESSAGES)

    assert response.truncated is False


def test_stream_flags_incomplete_event() -> None:
    events = [
        {"type": "response.output_text.delta", "delta": "半截答案"},
        {
            "type": "response.completed",
            "response": {
                "status": "incomplete",
                "incomplete_details": {"reason": "max_output_tokens"},
                "model": "gpt-6.1-sol",
            },
        },
    ]
    transport, _ = _collect_stream(events)

    response = ResponsesClient(
        LlmConfig(api_key="k", model="gpt-6.1-sol", wire_api="responses"),
        stream_transport=transport,
    ).stream(MESSAGES)

    assert response.text == "半截答案"
    assert response.truncated is True


def test_stream_flags_chat_finish_reason_length() -> None:
    events = [
        {"choices": [{"delta": {"content": "半截"}, "finish_reason": "length"}]},
    ]
    transport, _ = _collect_stream(events)

    response = ResponsesClient(
        LlmConfig(api_key="k", model=CHAT_MODEL), stream_transport=transport
    ).stream(MESSAGES)

    assert response.text == "半截"
    assert response.truncated is True


def test_stream_reports_truncated_empty_text_diagnostically() -> None:
    events = [
        {
            "type": "response.completed",
            "response": {
                "status": "incomplete",
                "incomplete_details": {"reason": "max_output_tokens"},
                "output": [{"type": "reasoning", "summary": []}],
                "model": "step-5-preview",
            },
        }
    ]
    transport, _ = _collect_stream(events)

    with pytest.raises(LlmRequestError, match="思考 token 吃满"):
        ResponsesClient(
            LlmConfig(api_key="k", model="step-5-preview", wire_api="responses"),
            stream_transport=transport,
        ).stream(MESSAGES)


def test_truncated_flag_survives_cache_roundtrip(tmp_path) -> None:
    from evaluation.generation.cache import ResponseCache

    calls: list[int] = []

    def transport(url, headers, body, timeout):
        calls.append(1)
        return {
            "status": "incomplete",
            "output_text": "半截",
            "choices": [{"message": {"content": "半截"}}],
        }

    cache = ResponseCache(tmp_path / "cache")
    client = ResponsesClient(
        LlmConfig(api_key="k", model="gpt-6.1-sol"), transport=transport
    )

    first = client.complete_cached(MESSAGES, cache=cache)
    second = client.complete_cached(MESSAGES, cache=cache)

    assert len(calls) == 1
    assert first.truncated is True
    assert second.cached is True and second.truncated is True


# ---------------------------------------------------------------------------
# Chat 流式
# ---------------------------------------------------------------------------


def test_chat_stream_reads_delta_content_and_usage() -> None:
    events = [
        {"choices": [{"delta": {"content": "你"}}]},
        {"choices": [{"delta": {"content": "好"}}], "usage": {"total_tokens": 5}},
    ]
    transport, calls = _collect_stream(events)
    seen: list[str] = []

    response = ResponsesClient(
        LlmConfig(api_key="k", model=CHAT_MODEL), stream_transport=transport
    ).stream(MESSAGES, on_delta=seen.append)

    assert seen == ["你", "好"]
    assert response.text == "你好"
    assert response.usage == {"total_tokens": 5}
    assert calls[0]["body"]["stream"] is True
    assert calls[0]["body"]["stream_options"] == {"include_usage": True}


def test_chat_stream_accepts_gateway_json_fallback() -> None:
    events = [{"type": "response.completed", "response": _chat_payload("整包")}]
    transport, _ = _collect_stream(events)
    seen: list[str] = []

    response = ResponsesClient(
        LlmConfig(api_key="k", model=CHAT_MODEL), stream_transport=transport
    ).stream(MESSAGES, on_delta=seen.append)

    assert seen == ["整包"]
    assert response.text == "整包"
    assert response.usage["total_tokens"] == 7


def test_chat_stream_retries_before_first_delta() -> None:
    attempts: list[int] = []
    delays: list[float] = []

    def transport(
        url: str, headers: dict[str, str], body: dict[str, Any], timeout: float
    ) -> Iterator[dict[str, Any]]:
        attempts.append(len(attempts) + 1)
        if len(attempts) == 1:
            raise LlmRequestError("boom", retryable=True)
        return iter([{"choices": [{"delta": {"content": "ok"}}]}])

    response = ResponsesClient(
        LlmConfig(api_key="k", model=CHAT_MODEL), stream_transport=transport, sleep=delays.append
    ).stream(MESSAGES)

    assert response.text == "ok"
    assert delays == [1]
    assert len(attempts) == 2


def test_chat_stream_does_not_retry_after_delta() -> None:
    calls: list[int] = []

    def transport(
        url: str, headers: dict[str, str], body: dict[str, Any], timeout: float
    ) -> Iterator[dict[str, Any]]:
        calls.append(1)
        return iter(
            [
                {"choices": [{"delta": {"content": "半"}}]},
                {"error": {"code": "server_error", "message": "断了"}},
            ]
        )

    with pytest.raises(LlmRequestError):
        ResponsesClient(
            LlmConfig(api_key="k", model=CHAT_MODEL), stream_transport=transport, sleep=lambda _: None
        ).stream(MESSAGES)

    assert len(calls) == 1
