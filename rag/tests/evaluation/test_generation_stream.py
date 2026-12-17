"""流式生成：SSE 解析、客户端回调、生成层与评测层的透传。"""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from evaluation.generation import evaluate_generation_query
from evaluation.generation.answer import generate_answer
from evaluation.generation.cache import ResponseCache
from evaluation.generation.llm import (
    DEFAULT_MODEL,
    LlmConfig,
    LlmRequestError,
    ResponsesClient,
    StreamTransport,
    _http_post_stream,
    parse_sse,
)
from evaluation.generation.metrics import _build_parser
from retrieval.hybrid import HybridRetriever, Thresholds
from support import build_tiny_index


def _stream_transport(
    chunks: list[str],
    *,
    model: str = DEFAULT_MODEL,
    usage: dict[str, int] | None = None,
) -> tuple[StreamTransport, SimpleNamespace]:
    """按给定增量造一个流式传输层，并记录调用次数与请求体。"""

    events = [
        {"type": "response.output_text.delta", "delta": chunk} for chunk in chunks
    ]
    events.append(
        {
            "type": "response.completed",
            "response": {"model": model, "usage": usage or {"output_tokens": 3}},
        }
    )
    state = SimpleNamespace(calls=0, body=None)

    def transport(
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> Any:
        state.calls += 1
        state.body = body
        return iter(events)

    return transport, state


# ---------------------------------------------------------------------------
# SSE 解析
# ---------------------------------------------------------------------------


def test_parse_sse_merges_multiline_data_and_skips_noise() -> None:
    lines = [
        b": keep-alive\n",
        b"event: response.output_text.delta\n",
        b'data: {"type": "response.output_text.delta", "delta": "\xe4\xbd\xa0"}\n',
        b"\n",
        b'data: {"type": "response.completed",\n',
        b'data:  "response": {"model": "m", "usage": {"input_tokens": 3}}}\n',
        b"\n",
        b"data: [DONE]\n",
    ]

    events = list(parse_sse(lines))

    assert [event["type"] for event in events] == [
        "response.output_text.delta",
        "response.completed",
    ]
    assert events[1]["response"]["usage"] == {"input_tokens": 3}


def test_parse_sse_skips_bad_json_lines() -> None:
    lines = [
        b"data: not-json\n",
        b"\n",
        b'data: {"type": "response.output_text.delta"}\n',
        b"\n",
    ]

    events = list(parse_sse(lines))

    assert [event["type"] for event in events] == ["response.output_text.delta"]


# ---------------------------------------------------------------------------
# 传输层：SSE 与“网关忽略 stream”时的 JSON 回退
# ---------------------------------------------------------------------------


class _SseResponse:
    headers = {"Content-Type": "text/event-stream"}

    def __init__(self, lines: list[bytes]) -> None:
        self._lines = lines

    def __iter__(self):
        return iter(self._lines)

    def close(self) -> None:
        pass


class _JsonResponse:
    headers = {"Content-Type": "application/json"}

    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def close(self) -> None:
        pass


def test_http_stream_parses_sse_events(monkeypatch: pytest.MonkeyPatch) -> None:
    from evaluation.generation import llm as llm_module

    lines = [
        b'data: {"type": "response.output_text.delta", "delta": "A"}\n',
        b"\n",
        b"data: [DONE]\n",
    ]
    monkeypatch.setattr(
        llm_module.urllib.request, "urlopen", lambda *a, **k: _SseResponse(lines)
    )

    events = list(_http_post_stream("http://x/responses", {}, {"stream": True}, 5.0))

    assert [event["type"] for event in events] == ["response.output_text.delta"]
    assert events[0]["delta"] == "A"


def test_http_stream_falls_back_to_json_body(monkeypatch: pytest.MonkeyPatch) -> None:
    from evaluation.generation import llm as llm_module

    payload = json.dumps(
        {"model": DEFAULT_MODEL, "output_text": "hi", "usage": {"input_tokens": 2}}
    ).encode("utf-8")
    monkeypatch.setattr(
        llm_module.urllib.request, "urlopen", lambda *a, **k: _JsonResponse(payload)
    )

    events = list(_http_post_stream("http://x/responses", {}, {"stream": True}, 5.0))

    assert len(events) == 1
    assert events[0]["type"] == "response.completed"
    assert events[0]["response"]["output_text"] == "hi"


# ---------------------------------------------------------------------------
# ResponsesClient.stream
# ---------------------------------------------------------------------------


def test_stream_emits_deltas_and_reads_usage() -> None:
    transport, state = _stream_transport(["你", "好"])
    client = ResponsesClient(
        LlmConfig(api_key="k", model=DEFAULT_MODEL, wire_api="responses"), stream_transport=transport
    )
    seen: list[str] = []

    response = client.stream(
        [{"role": "user", "content": "q"}], on_delta=seen.append
    )

    assert seen == ["你", "好"]
    assert response.text == "你好"
    assert response.usage == {"output_tokens": 3}
    assert state.body["stream"] is True
    assert state.body["model"] == DEFAULT_MODEL


def test_stream_without_callback_still_returns_text() -> None:
    transport, _ = _stream_transport(["完整", "答案"])
    client = ResponsesClient(
        LlmConfig(api_key="k", model=DEFAULT_MODEL, wire_api="responses"), stream_transport=transport
    )

    response = client.stream([{"role": "user", "content": "q"}])

    assert response.text == "完整答案"


def test_stream_cache_hit_replays_full_text_once(tmp_path: Path) -> None:
    transport, state = _stream_transport(["缓", "存"])
    cache = ResponseCache(tmp_path / "cache")
    client = ResponsesClient(
        LlmConfig(api_key="k", model=DEFAULT_MODEL, wire_api="responses"),
        stream_transport=transport,
    )
    messages = [{"role": "user", "content": "q"}]

    first = client.stream(messages, cache=cache, on_delta=lambda _: None)
    second_seen: list[str] = []
    second = client.stream(messages, cache=cache, on_delta=second_seen.append)

    assert state.calls == 1
    assert first.cached is False
    assert second.cached is True
    assert second_seen == ["缓存"]
    assert second.text == "缓存"


def test_stream_responses_wire_accepts_gateway_json_fallback() -> None:
    """网关忽略 stream 回整包 JSON 时，responses 线也要取到正文。"""

    def transport(url, headers, body, timeout):
        yield {
            "type": "response.completed",
            "response": {
                "model": "gpt-6.1-sol",
                "output_text": "整包答案 [1]",
                "usage": {"output_tokens": 3},
            },
        }

    seen: list[str] = []
    client = ResponsesClient(
        LlmConfig(api_key="k", model="gpt-6.1-sol", wire_api="responses"),
        stream_transport=transport,
    )

    response = client.stream([{"role": "user", "content": "q"}], on_delta=seen.append)

    assert seen == ["整包答案 [1]"]
    assert response.text == "整包答案 [1]"
    assert response.usage == {"output_tokens": 3}


def test_stream_responses_wire_json_fallback_extracts_output_array() -> None:
    def transport(url, headers, body, timeout):
        yield {
            "type": "response.completed",
            "response": {
                "model": "gpt-6.1-sol",
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "来自 output[]"}],
                    }
                ],
            },
        }

    client = ResponsesClient(
        LlmConfig(api_key="k", model="gpt-6.1-sol", wire_api="responses"),
        stream_transport=transport,
    )

    assert client.stream([{"role": "user", "content": "q"}]).text == "来自 output[]"


def test_stream_responses_wire_json_fallback_reports_failure() -> None:
    def transport(url, headers, body, timeout):
        yield {
            "type": "response.completed",
            "response": {
                "status": "failed",
                "error": {"code": "content_filter", "message": "被拦"},
            },
        }

    client = ResponsesClient(
        LlmConfig(api_key="k", model="gpt-6.1-sol", wire_api="responses"),
        stream_transport=transport,
        sleep=lambda _: None,
    )

    with pytest.raises(LlmRequestError) as excinfo:
        client.stream([{"role": "user", "content": "q"}])

    assert "上游返回失败" in str(excinfo.value)
    assert "被拦" in str(excinfo.value)


def test_stream_responses_wire_does_not_duplicate_text_after_deltas() -> None:
    def transport(url, headers, body, timeout):
        yield {"type": "response.output_text.delta", "delta": "你好"}
        yield {
            "type": "response.completed",
            "response": {"model": "gpt-6.1-sol", "output_text": "你好"},
        }

    seen: list[str] = []
    client = ResponsesClient(
        LlmConfig(api_key="k", model="gpt-6.1-sol", wire_api="responses"),
        stream_transport=transport,
    )

    response = client.stream([{"role": "user", "content": "q"}], on_delta=seen.append)

    assert seen == ["你好"]
    assert response.text == "你好"


# ---------------------------------------------------------------------------
# generate_answer 与 evaluate_generation_query
# ---------------------------------------------------------------------------


class _StreamingClient:
    """只实现流式入口；若调用非流式路径说明透传错了。"""

    def __init__(self, chunks: list[str]) -> None:
        self.chunks = chunks
        self.calls = 0

    def stream(self, messages, *, cache=None, effort=None, on_delta=None):
        self.calls += 1
        for chunk in self.chunks:
            on_delta(chunk)
        return SimpleNamespace(
            text="".join(self.chunks),
            usage={"output_tokens": 4},
            latency_ms=3,
            model="fake",
        )

    def complete_cached(self, messages, *, cache=None, effort=None):
        raise AssertionError("流式路径不应调用 complete_cached")


def _retriever(tmp_path: Path) -> HybridRetriever:
    index_dir, manifest_path, provider = build_tiny_index(tmp_path)
    return HybridRetriever(
        index_dir,
        manifest_path,
        provider,
        thresholds=Thresholds(answer=0.0, weak=0.0),
    )


def _row(query_id: str = "q-rop") -> dict[str, Any]:
    return {
        "query_id": query_id,
        "query": "ROP 怎么利用",
        "question_type": "single_hop",
        "difficulty": {
            "evidence_span": "single_chunk",
            "hops": 1,
            "ambiguity": "clear",
            "distractor_density": "low",
        },
        "requires_no_answer": False,
        "expected_record_ids": ["exp:pwn:demo"],
        "key_points": ["要点一"],
        "reference_answer": "参考答案",
    }


def test_generate_answer_streams_tokens(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    result = retriever.retrieve("ROP 怎么利用", limit=5)
    client = _StreamingClient(["ROP ", "链 [1]"])
    seen: list[str] = []

    generated = generate_answer("ROP 怎么利用", result, client, on_delta=seen.append)

    assert client.calls == 1
    assert seen == ["ROP ", "链 [1]"]
    assert generated.answer == "ROP 链 [1]"
    assert generated.citations == (1,)


def test_evaluate_generation_query_forwards_deltas(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)
    client = _StreamingClient(["答案 ", "正文 [1]"])
    seen: list[str] = []

    outcome = evaluate_generation_query(
        _row(),
        retriever,
        client,
        on_answer_delta=seen.append,
        max_records=1,
        max_chunks=1,
    )

    assert seen == ["答案 ", "正文 [1]"]
    assert outcome.answer == "答案 正文 [1]"
    assert outcome.errors == ()
    assert outcome.abstained is False


def test_evaluate_generation_query_records_generate_failure(tmp_path: Path) -> None:
    retriever = _retriever(tmp_path)

    class _FailingClient:
        def stream(self, messages, *, cache=None, effort=None, on_delta=None):
            raise LlmRequestError("boom", retryable=False)

        def complete_cached(self, messages, *, cache=None, effort=None):
            raise LlmRequestError("boom", retryable=False)

    failed = evaluate_generation_query(_row("q-fail"), retriever, _FailingClient())
    recovered = evaluate_generation_query(
        _row("q-ok"),
        retriever,
        _StreamingClient(["ok"]),
        on_answer_delta=lambda _: None,
    )

    assert failed.abstained is False
    assert failed.generation_failed is True
    assert failed.answer == ""
    assert failed.errors == ("generate: boom",)
    assert recovered.errors == ()
    assert recovered.answer == "ok"


# ---------------------------------------------------------------------------
# 参数契约
# ---------------------------------------------------------------------------


def test_parser_defaults_point_at_llm_and_embedding_models() -> None:
    args = _build_parser().parse_args([])

    assert args.model == DEFAULT_MODEL
    assert args.wire_api == "auto"
    assert str(args.embedding_model).endswith("bge-m3")
    assert args.no_stream is False
    assert args.concurrency == 10
    assert (args.max_records, args.max_chunks, args.max_chars) == (5, 2, 12000)


def test_run_concurrent_keeps_input_order() -> None:
    from evaluation.generation.metrics import _run_concurrent

    rows = [{"query_id": f"q{i}"} for i in range(6)]
    done_order: list[str] = []

    def worker(row):
        # 后面的先完成，验证结果仍按输入顺序
        index = int(row["query_id"][1:])
        time.sleep(0.01 * (5 - index))
        return SimpleNamespace(query_id=row["query_id"])

    outcomes = _run_concurrent(
        rows,
        worker,
        max_workers=3,
        on_done=lambda done, total, outcome: done_order.append(outcome.query_id),
    )

    assert [item.query_id for item in outcomes] == [f"q{i}" for i in range(6)]
    assert sorted(done_order) == [f"q{i}" for i in range(6)]


def test_response_cache_concurrent_puts_do_not_collide(tmp_path: Path) -> None:
    import threading as _threading

    from evaluation.generation.cache import ResponseCache

    cache = ResponseCache(tmp_path / "cache")
    key = "same-key"
    errors: list[BaseException] = []

    def writer(index: int) -> None:
        try:
            for _ in range(20):
                cache.put(key, {"text": f"v{index}", "model": "m", "usage": {}})
        except BaseException as exc:  # pragma: no cover - 失败时带出
            errors.append(exc)

    threads = [_threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    hit = cache.get(key)
    assert hit is not None and hit["text"].startswith("v")


def test_model_env_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CTFRAG_LLM_MODEL", "other-model")
    monkeypatch.setenv("API_KEY", "k")

    assert LlmConfig.from_env().model == DEFAULT_MODEL

