"""上游错误重试：默认 5 次、间隔 1/2/4/8/16 秒。"""

from __future__ import annotations

import io
import urllib.error
from collections.abc import Iterator, Mapping
from typing import Any

import pytest
from evaluation.generation.llm import (
    DEFAULT_MODEL,
    LlmConfig,
    LlmRequestError,
    ResponsesClient,
    _http_post,
)

MESSAGES = [{"role": "user", "content": "q"}]


def _config() -> LlmConfig:
    return LlmConfig(api_key="k", model=DEFAULT_MODEL, wire_api="responses")


class _Delays:
    """记录 ``sleep`` 参数，测试里不真的等待。"""

    def __init__(self) -> None:
        self.values: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.values.append(seconds)


def _ok_payload(text: str = "ok") -> dict[str, Any]:
    return {"model": DEFAULT_MODEL, "output_text": text, "usage": {"input_tokens": 1}}


def test_complete_retries_five_times_with_exponential_backoff() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        if calls["count"] <= 5:
            raise LlmRequestError("HTTP 502: upstream", retryable=True)
        return _ok_payload()

    client = ResponsesClient(_config(), transport=transport, sleep=delays)
    response = client.complete(MESSAGES)

    assert response.text == "ok"
    assert calls["count"] == 6
    assert delays.values == [1.0, 2.0, 4.0, 8.0, 16.0]


def test_complete_gives_up_after_five_retries() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        raise LlmRequestError("HTTP 503: down", retryable=True)

    client = ResponsesClient(_config(), transport=transport, sleep=delays)

    with pytest.raises(LlmRequestError, match="HTTP 503"):
        client.complete(MESSAGES)

    assert calls["count"] == 6
    assert delays.values == [1.0, 2.0, 4.0, 8.0, 16.0]


def test_timeout_is_retried_at_most_once() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        raise LlmRequestError("请求失败: timed out", retryable=True, timeout=True)

    client = ResponsesClient(_config(), transport=transport, sleep=delays)

    with pytest.raises(LlmRequestError, match="timed out"):
        client.complete(MESSAGES)

    assert calls["count"] == 2
    assert delays.values == [1.0]


def test_timeout_recovers_on_single_retry() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        if calls["count"] == 1:
            raise LlmRequestError("请求失败: timed out", retryable=True, timeout=True)
        return _ok_payload("recovered")

    client = ResponsesClient(_config(), transport=transport, sleep=delays)

    assert client.complete(MESSAGES).text == "recovered"
    assert calls["count"] == 2
    assert delays.values == [1.0]


def test_non_timeout_errors_still_get_five_retries() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        raise LlmRequestError("请求失败: connection reset", retryable=True)

    client = ResponsesClient(_config(), transport=transport, sleep=delays)

    with pytest.raises(LlmRequestError):
        client.complete(MESSAGES)

    assert calls["count"] == 6


def test_complete_does_not_retry_non_retryable_error() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        raise LlmRequestError("HTTP 400: bad model", retryable=False)

    client = ResponsesClient(_config(), transport=transport, sleep=delays)

    with pytest.raises(LlmRequestError, match="HTTP 400"):
        client.complete(MESSAGES)

    assert calls["count"] == 1
    assert delays.values == []


def test_failed_payload_is_retried() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        if calls["count"] == 1:
            return {
                "status": "failed",
                "error": {"code": "server_error", "message": "boom"},
            }
        return _ok_payload("recovered")

    client = ResponsesClient(_config(), transport=transport, sleep=delays)
    response = client.complete(MESSAGES)

    assert response.text == "recovered"
    assert calls["count"] == 2
    assert delays.values == [1.0]


def test_content_filter_failure_is_not_retried() -> None:
    delays = _Delays()
    calls = {"count": 0}

    def transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> dict[str, Any]:
        calls["count"] += 1
        return {
            "status": "failed",
            "error": {"code": "content_filter", "message": "blocked"},
        }

    client = ResponsesClient(_config(), transport=transport, sleep=delays)

    with pytest.raises(LlmRequestError, match="blocked"):
        client.complete(MESSAGES)

    assert calls["count"] == 1
    assert delays.values == []


def _stream_events(text: str) -> list[dict[str, Any]]:
    return [
        {"type": "response.output_text.delta", "delta": text},
        {
            "type": "response.completed",
            "response": {"model": DEFAULT_MODEL, "usage": {"output_tokens": 1}},
        },
    ]


def test_stream_retries_before_first_delta() -> None:
    delays = _Delays()
    attempts = {"count": 0}

    def stream_transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> Iterator[Mapping[str, Any]]:
        attempts["count"] += 1
        if attempts["count"] <= 2:
            raise LlmRequestError("请求失败: timed out", retryable=True)
        return iter(_stream_events("好"))

    client = ResponsesClient(_config(), stream_transport=stream_transport, sleep=delays)
    seen: list[str] = []

    response = client.stream(MESSAGES, on_delta=seen.append)

    assert attempts["count"] == 3
    assert delays.values == [1.0, 2.0]
    assert seen == ["好"]
    assert response.text == "好"


def test_stream_retries_failed_event_before_first_delta() -> None:
    delays = _Delays()
    attempts = {"count": 0}

    def stream_transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> Iterator[Mapping[str, Any]]:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return iter(
                [
                    {
                        "type": "response.failed",
                        "response": {
                            "status": "failed",
                            "error": {"code": "server_error", "message": "boom"},
                        },
                    }
                ]
            )
        return iter(_stream_events("恢复"))

    client = ResponsesClient(_config(), stream_transport=stream_transport, sleep=delays)

    response = client.stream(MESSAGES)

    assert response.text == "恢复"
    assert attempts["count"] == 2
    assert delays.values == [1.0]


def test_stream_does_not_retry_after_delta() -> None:
    delays = _Delays()
    attempts = {"count": 0}

    def stream_transport(
        url: str, headers: Mapping[str, str], body: Mapping[str, Any], timeout: float
    ) -> Iterator[Mapping[str, Any]]:
        attempts["count"] += 1

        def events() -> Iterator[Mapping[str, Any]]:
            yield {"type": "response.output_text.delta", "delta": "半"}
            raise LlmRequestError("读取流失败: reset", retryable=True)

        return events()

    client = ResponsesClient(_config(), stream_transport=stream_transport, sleep=delays)

    with pytest.raises(LlmRequestError, match="读取流失败"):
        client.stream(MESSAGES)

    assert attempts["count"] == 1
    assert delays.values == []


def test_client_defaults_to_five_retries() -> None:
    client = ResponsesClient(_config(), transport=lambda *args: _ok_payload())

    assert client.max_retries == 5


def test_http_status_policy_marks_transient_codes_retryable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def invoke(code: int) -> bool:
        error = urllib.error.HTTPError(
            "http://x/responses",
            code,
            "err",
            {},
            io.BytesIO(b'{"error": "boom"}'),
        )
        monkeypatch.setattr(
            "urllib.request.urlopen",
            lambda *args, **kwargs: (_ for _ in ()).throw(error),
        )
        with pytest.raises(LlmRequestError) as caught:
            _http_post("http://x/responses", {}, {}, 1.0)
        return caught.value.retryable

    assert invoke(408) is True
    assert invoke(429) is True
    assert invoke(503) is True
    assert invoke(400) is False


def test_incomplete_read_is_wrapped_as_retryable_request_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """http.client.IncompleteRead 不是 OSError：原先直接穿透成未捕获异常，整批评测崩溃。"""

    import http.client

    class _BrokenResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            raise http.client.IncompleteRead(b"partial", 2677)

    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *args, **kwargs: _BrokenResponse()
    )

    with pytest.raises(LlmRequestError, match="IncompleteRead") as caught:
        _http_post("http://x/responses", {}, {}, 1.0)

    assert caught.value.retryable is True
    assert caught.value.timeout is False


def test_incomplete_read_in_stream_is_wrapped_as_retryable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import http.client

    class _BrokenResponse:
        headers = {"Content-Type": "application/json"}

        def read(self):
            raise http.client.IncompleteRead(b"partial", 100)

        def close(self):
            pass

    monkeypatch.setattr(
        "urllib.request.urlopen", lambda *args, **kwargs: _BrokenResponse()
    )

    from evaluation.generation.llm import _http_post_stream

    with pytest.raises(LlmRequestError, match="读取流失败"):
        list(_http_post_stream("http://x/responses", {}, {}, 1.0))
