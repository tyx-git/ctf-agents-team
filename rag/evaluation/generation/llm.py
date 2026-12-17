"""OpenAI 兼容 API 的最小客户端。

只用标准库 ``urllib``，不引入 openai SDK：评测是离线可跑的附加能力，不应该把
HTTP 客户端变成流水线的硬依赖。

支持两种线协议，由 ``LlmConfig.wire_api`` 选择：

- ``chat``：OpenAI Chat Completions（``POST /chat/completions``），DeepSeek 官方
  主推的格式。请求体用 ``messages`` + ``max_tokens``，思考模式通过
  ``thinking.type=enabled`` 与顶层 ``reasoning_effort`` 打开，流式以
  ``data: [DONE]`` 结束。
- ``responses``：OpenAI Responses（``POST /responses``），请求体用 ``input`` 消息
  数组 + ``reasoning.effort``，响应从 ``output[]`` 的 ``output_text`` 片段拼接。

``auto``（默认）按模型名选择：``deepseek`` 前缀走 ``chat``，其余走 ``responses``。
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from http.client import HTTPException
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

DEFAULT_BASE_URL = "https://a6api666.top/v1"
DEFAULT_MODEL = "hy4-flash"
DEFAULT_EFFORT = "high"
DEFAULT_TIMEOUT = 600.0
DEFAULT_REASONING_MAX_OUTPUT_TOKENS = 65536
DEFAULT_WIRE_API = "auto"
API_KEY_ENV = "API_KEY"
WIRE_API_CHOICES = ("auto", "chat", "responses")
# 超时最多再试一次：单次已等满 timeout，重试 5 次会把一条挂起放大成小时级。
MAX_TIMEOUT_RETRIES = 1

# 上游失败响应里值得重试的错误码；不在表里的（如 content_filter）重试也没用。
_RETRYABLE_FAILURE_CODES = frozenset(
    {
        "server_error",
        "internal_error",
        "rate_limit_exceeded",
        "rate_limit_error",
        "overloaded",
        "service_unavailable",
        "timeout",
    }
)

# 传输层签名：url、headers、body、timeout -> 解析后的 JSON dict。
Transport = Callable[[str, Mapping[str, str], Mapping[str, Any], float], dict[str, Any]]
# 流式传输层：同样四参，返回逐个 SSE 事件 dict 的迭代器。
StreamTransport = Callable[
    [str, Mapping[str, str], Mapping[str, Any], float],
    Iterator[Mapping[str, Any]],
]


def resolve_wire_api(model: str, requested: str = DEFAULT_WIRE_API) -> str:
    """把 ``auto`` 解析成具体线协议；显式值原样返回。"""

    if requested not in WIRE_API_CHOICES:
        raise LlmConfigError(
            f"wire_api 只能是 {'/'.join(WIRE_API_CHOICES)}，收到 {requested!r}"
        )
    if requested != "auto":
        return requested
    # DeepSeek 官方的 Responses 兼容层较新，中转站通常只在 Chat Completions 上
    # 完整实现思考模式，所以 DeepSeek 模型默认走 chat。
    return "chat" if model.strip().lower().startswith("deepseek") else "responses"


class LlmError(RuntimeError):
    """LLM 调用的统一错误；``code`` 供 CLI 与测试分支。"""

    code = "llm_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code:
            self.code = code


class LlmConfigError(LlmError):
    """配置缺失或不合法（例如没有 API_KEY）。"""

    code = "llm_config"


class LlmRequestError(LlmError):
    """请求失败：超时、鉴权、限流、响应结构异常。"""

    code = "llm_request"

    def __init__(
        self,
        message: str,
        *,
        retryable: bool = False,
        timeout: bool = False,
        code: str | None = None,
    ) -> None:
        super().__init__(message, code=code)
        self.retryable = retryable
        self.timeout = timeout


def _is_timeout(exc: BaseException) -> bool:
    """超时单独识别：urllib 把 socket 超时包在 URLError.reason 里。"""

    if isinstance(exc, TimeoutError):
        return True
    reason = getattr(exc, "reason", None)
    return isinstance(reason, TimeoutError) or "timed out" in str(exc).lower()


@dataclass(frozen=True)
class LlmConfig:
    """一次评测用到的端点与模型参数。"""

    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str = ""
    reasoning_effort: str = DEFAULT_EFFORT
    timeout: float = DEFAULT_TIMEOUT
    max_output_tokens: int = 2048
    reasoning_max_output_tokens: int = DEFAULT_REASONING_MAX_OUTPUT_TOKENS
    wire_api: str = DEFAULT_WIRE_API

    @classmethod
    def from_env(cls) -> "LlmConfig":
        """密钥固定读 ``API_KEY``；端点与推理强度可由 ``CTFRAG_LLM_*`` 覆盖。

        模型名不读环境变量：它只由命令行 ``--model`` 指定，避免同一次评测里
        模型来源不唯一、缓存键与报告对不上。
        """

        return cls(
            base_url=os.environ.get("CTFRAG_LLM_BASE_URL", DEFAULT_BASE_URL),
            model=DEFAULT_MODEL,
            api_key=os.environ.get(API_KEY_ENV, ""),
            reasoning_effort=os.environ.get("CTFRAG_LLM_EFFORT", DEFAULT_EFFORT),
        )

    def validate(self) -> None:
        if not self.api_key:
            raise LlmConfigError(
                f"缺少环境变量 {API_KEY_ENV}；先设置 "
                '$env:API_KEY="<key>" 再运行生成层评测'
            )
        if not self.base_url.startswith(("http://", "https://")):
            raise LlmConfigError(f"base_url 不合法: {self.base_url}")
        if not self.model:
            raise LlmConfigError("model 不能为空")
        resolve_wire_api(self.model, self.wire_api)

    @property
    def resolved_wire_api(self) -> str:
        """``auto`` 解析后的实际线协议。"""

        return resolve_wire_api(self.model, self.wire_api)

    @property
    def endpoint(self) -> str:
        path = "/chat/completions" if self.resolved_wire_api == "chat" else "/responses"
        return self.base_url.rstrip("/") + path


@dataclass(frozen=True)
class LlmResponse:
    """一次调用的文本、用量与耗时；``truncated`` 表示被输出上限截断。"""

    text: str
    model: str
    usage: dict[str, int] = field(default_factory=dict)
    latency_ms: int = 0
    cached: bool = False
    truncated: bool = False


def _http_post(
    url: str,
    headers: Mapping[str, str],
    body: Mapping[str, Any],
    timeout: float,
) -> dict[str, Any]:
    """真正发请求；把 HTTP 状态映射成可区分的错误。"""

    request = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=dict(headers),
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        retryable = exc.code in (408, 429) or exc.code >= 500
        raise LlmRequestError(
            f"HTTP {exc.code}: {detail}", retryable=retryable
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LlmRequestError(
            f"请求失败: {exc}", retryable=True, timeout=_is_timeout(exc)
        ) from exc
    except HTTPException as exc:
        # IncompleteRead / RemoteDisconnected 等：上游中途断开，重试可能恢复。
        raise LlmRequestError(f"请求失败: {exc}", retryable=True) from exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise LlmRequestError(f"响应不是 JSON: {raw[:200]}") from exc
    if not isinstance(payload, dict):
        raise LlmRequestError(f"响应顶层不是对象: {type(payload).__name__}")
    return payload


def parse_sse(lines: Iterable[bytes | str]) -> Iterator[Mapping[str, Any]]:
    """把 SSE 行流解析成事件 dict；坏行跳过，``[DONE]`` 表示结束。

    一个事件由若干 ``data:`` 行组成、以空行分隔；``event:``、注释行与心跳都
    与服务端协议有关，这里只关心载荷。
    """

    data: list[str] = []
    for raw in lines:
        line = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        line = line.rstrip("\r\n")
        if not line:
            if not data:
                continue
            payload = "\n".join(data)
            data.clear()
            if payload.strip() == "[DONE]":
                return
            try:
                event = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if isinstance(event, Mapping):
                yield event
            continue
        if line.startswith(":") or line.startswith("event:"):
            continue
        if line.startswith("data:"):
            data.append(line[5:].lstrip())

    if data:
        payload = "\n".join(data).strip()
        data.clear()
        if payload and payload != "[DONE]":
            try:
                event = json.loads(payload)
            except json.JSONDecodeError:
                event = None
            if isinstance(event, Mapping):
                yield event


def _http_post_stream(
    url: str,
    headers: Mapping[str, str],
    body: Mapping[str, Any],
    timeout: float,
) -> Iterator[Mapping[str, Any]]:
    """真正发流式请求；网关忽略 ``stream`` 时回退成整包 JSON 的单个事件。"""

    request = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=dict(headers),
        method="POST",
    )
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        retryable = exc.code in (408, 429) or exc.code >= 500
        raise LlmRequestError(
            f"HTTP {exc.code}: {detail}", retryable=retryable
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LlmRequestError(
            f"请求失败: {exc}", retryable=True, timeout=_is_timeout(exc)
        ) from exc
    except HTTPException as exc:
        # 连接在收到响应头前被断开（RemoteDisconnected）等。
        raise LlmRequestError(f"请求失败: {exc}", retryable=True) from exc

    try:
        content_type = str(response.headers.get("Content-Type", "")).lower()
        if "text/event-stream" not in content_type:
            raw = response.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise LlmRequestError(f"响应不是 JSON: {raw[:200]}", retryable=False) from exc
            if not isinstance(payload, Mapping):
                raise LlmRequestError(
                    f"响应顶层不是对象: {type(payload).__name__}", retryable=False
                )
            yield {"type": "response.completed", "response": payload}
            return
        yield from parse_sse(response)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LlmRequestError(
            f"读取流失败: {exc}", retryable=True, timeout=_is_timeout(exc)
        ) from exc
    except HTTPException as exc:
        # 读 SSE 中途连接被断开（IncompleteRead / RemoteDisconnected）。
        raise LlmRequestError(f"读取流失败: {exc}", retryable=True) from exc
    finally:
        response.close()


def _missing_text_error(payload: Mapping[str, Any], *, truncated: bool) -> LlmRequestError:
    """没有正文时的错误；被输出上限截断时给出可诊断的提示。"""

    if truncated:
        return LlmRequestError(
            "响应被输出上限截断且没有正文（思考 token 吃满 max_output_tokens；"
            "调大 reasoning_max_output_tokens 或降低 effort）",
            code="truncated",
        )
    return LlmRequestError(f"响应里没有文本: {json.dumps(payload, ensure_ascii=False)[:300]}")


def extract_text(payload: Mapping[str, Any], *, truncated: bool | None = None) -> str:
    """从 Responses 响应里取正文；兼容聚合字段与 ``output[]`` 两种形态。"""

    aggregated = payload.get("output_text")
    if isinstance(aggregated, str) and aggregated.strip():
        return aggregated.strip()

    parts: list[str] = []
    for item in payload.get("output") or []:
        if not isinstance(item, Mapping) or item.get("type") != "message":
            continue
        for content in item.get("content") or []:
            if not isinstance(content, Mapping):
                continue
            if content.get("type") not in ("output_text", "text"):
                continue
            text = content.get("text")
            if isinstance(text, str):
                parts.append(text)
    text = "".join(parts).strip()
    if not text:
        raise _missing_text_error(
            payload, truncated=_is_truncated(payload) if truncated is None else truncated
        )
    return text


def extract_chat_text(payload: Mapping[str, Any], *, truncated: bool | None = None) -> str:
    """从 Chat Completions 响应里取正文；忽略 ``reasoning_content``。"""

    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        message = choices[0].get("message") if isinstance(choices[0], Mapping) else None
        content = message.get("content") if isinstance(message, Mapping) else None
        if isinstance(content, str) and content.strip():
            return content.strip()
        if isinstance(content, list):
            parts = [
                part["text"]
                for part in content
                if isinstance(part, Mapping)
                and part.get("type") in ("text", "output_text")
                and isinstance(part.get("text"), str)
            ]
            joined = "".join(parts).strip()
            if joined:
                return joined
    raise _missing_text_error(
        payload, truncated=_is_truncated(payload) if truncated is None else truncated
    )


def extract_usage(payload: Mapping[str, Any]) -> dict[str, int]:
    usage = payload.get("usage") or {}
    if not isinstance(usage, Mapping):
        return {}
    return {
        str(key): int(value)
        for key, value in usage.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    }


def parse_json(text: str) -> Any:
    """解析模型返回的 JSON：容忍 ``` 围栏和前后解释文字。

    从最早的 ``{`` 或 ``[`` 开始尝试解码，因此 ``{"matched": ["x"]}`` 不会退化成
    只取出内层数组。
    """

    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("\n", 1)[1] if "\n" in stripped else stripped
        if stripped.endswith("```"):
            stripped = stripped[:-3]
        stripped = stripped.strip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    for match in re.finditer(r"[\[{]", stripped):
        try:
            value, _ = decoder.raw_decode(stripped, match.start())
        except json.JSONDecodeError:
            continue
        return value
    raise LlmRequestError(f"无法解析为 JSON: {text[:200]}")


def _error_fields(obj: Mapping[str, Any]) -> tuple[str, str]:
    """从响应或事件里取 ``(code, message)``；兼容 ``error`` 是对象或字符串。"""

    error = obj.get("error")
    if isinstance(error, Mapping):
        return str(error.get("code") or ""), str(error.get("message") or "")
    if isinstance(error, str):
        return "", error
    return "", str(obj.get("message") or "")


def _failure_from_payload(
    payload: Mapping[str, Any], *, prefix: str
) -> LlmRequestError | None:
    """把 ``status=failed`` 或带 ``error`` 的响应转成请求错误；成功响应返回 None。"""

    error = payload.get("error")
    if payload.get("status") != "failed" and not error:
        return None
    code, message = _error_fields(payload)
    if not message:
        message = json.dumps(error if error else payload, ensure_ascii=False)[:300]
    # 未知错误码多半也是上游抖动，一并重试；明确不可重试的码（如 content_filter）跳过。
    retryable = code in _RETRYABLE_FAILURE_CODES or not code
    return LlmRequestError(f"{prefix}: {message}", retryable=retryable)


def _failure_from_event(event: Mapping[str, Any]) -> LlmRequestError:
    """把流式 ``response.failed`` / ``error`` 事件转成请求错误。"""

    response = event.get("response")
    if isinstance(response, Mapping):
        nested = _failure_from_payload(response, prefix="流式响应失败")
        if nested is not None:
            return nested
    code, message = _error_fields(event)
    if not message:
        message = json.dumps(event, ensure_ascii=False)[:300]
    retryable = code in _RETRYABLE_FAILURE_CODES or not code
    return LlmRequestError(f"流式响应失败: {message}", retryable=retryable)


def _is_truncated(payload: Mapping[str, Any]) -> bool:
    """响应是否被输出上限截断（``status=incomplete`` 或 finish_reason=length）。

    截断不是错误：文本照常返回，但要打上标记，否则半截答案会被当成完整答案
    参与完整性/正确性判分，报告也无法区分。
    """

    status = payload.get("status")
    if isinstance(status, str) and status.strip().lower() == "incomplete":
        return True
    for choice in payload.get("choices") or []:
        if isinstance(choice, Mapping) and choice.get("finish_reason") == "length":
            return True
    return False


def _should_retry(
    exc: LlmRequestError, retry: int, max_retries: int, timeout_retries: int
) -> bool:
    """是否再试一次：普通 retryable 错误最多 max_retries 次，超时单独限次。"""

    if not exc.retryable or retry >= max_retries:
        return False
    if exc.timeout and timeout_retries >= MAX_TIMEOUT_RETRIES:
        return False
    return True


class ResponsesClient:
    """OpenAI 兼容客户端；``transport`` / ``stream_transport`` 可注入，测试不需要网络。

    上游 429/5xx、连接中断与 ``status=failed`` 响应默认重试 5 次，间隔依次为
    1、2、4、8、16 秒；超时最多再试 1 次（单次已等满 timeout）；流式响应在已经
    输出增量后不再重试，避免重复打印。
    """

    def __init__(
        self,
        config: LlmConfig | None = None,
        *,
        transport: Transport | None = None,
        stream_transport: StreamTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_retries: int = 5,
    ) -> None:
        self.config = config or LlmConfig.from_env()
        if transport is None and stream_transport is None:
            self.config.validate()
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")
        self._transport = transport or _http_post
        self._stream_transport = stream_transport or _http_post_stream
        self._sleep = sleep
        self.max_retries = max_retries

    def _request_body(
        self,
        messages: Sequence[Mapping[str, str]],
        effort: str | None,
        *,
        stream: bool = False,
    ) -> dict[str, Any]:
        """按当前线协议组装请求体；流式只多 ``stream`` 与用量开关。"""

        effective_effort = effort or self.config.reasoning_effort
        thinking = effective_effort != "none"
        # 思考模式下 reasoning token 计入输出上限：上限太小会让思维链吃满配额、
        # 正文为空（status=incomplete / finish_reason=length）。两种线协议统一用
        # reasoning_max_output_tokens 显式写出，避免中转站套用更小的默认值。
        output_limit = (
            self.config.reasoning_max_output_tokens
            if thinking
            else self.config.max_output_tokens
        )
        if self.config.resolved_wire_api == "chat":
            body: dict[str, Any] = {
                "model": self.config.model,
                "messages": [
                    {"role": message["role"], "content": message["content"]}
                    for message in messages
                ],
                "reasoning_effort": effective_effort,
                "max_tokens": output_limit,
            }
            if thinking and self.config.model.strip().lower().startswith("deepseek"):
                body["thinking"] = {"type": "enabled"}
            if stream:
                body["stream"] = True
                body["stream_options"] = {"include_usage": True}
            return body

        body = {
            "model": self.config.model,
            "input": [
                {
                    "role": message["role"],
                    "content": [{"type": "input_text", "text": message["content"]}],
                }
                for message in messages
            ],
            "reasoning": {"effort": effective_effort},
            "max_output_tokens": output_limit,
            "store": False,
        }
        if stream:
            body["stream"] = True
        return body

    @property
    def _headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.api_key}",
        }

    def complete(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        effort: str | None = None,
    ) -> LlmResponse:
        """把消息数组发出去，返回文本与用量。"""

        if not messages:
            raise ValueError("messages 不能为空")

        body = self._request_body(messages, effort)
        headers = self._headers
        wire = self.config.resolved_wire_api

        retry = 0
        timeout_retries = 0
        while True:
            started = time.monotonic()
            try:
                payload = self._transport(
                    self.config.endpoint, headers, body, self.config.timeout
                )
                failure = _failure_from_payload(payload, prefix="上游返回失败")
                if failure is not None:
                    raise failure
            except LlmRequestError as exc:
                if _should_retry(exc, retry, self.max_retries, timeout_retries):
                    if exc.timeout:
                        timeout_retries += 1
                    # 退避 1、2、4、8、16 秒；上游抖动通常几秒内恢复。
                    self._sleep(2**retry)
                    retry += 1
                    continue
                raise
            latency_ms = int((time.monotonic() - started) * 1000)
            text = (
                extract_chat_text(payload)
                if wire == "chat"
                else extract_text(payload)
            )
            return LlmResponse(
                text=text,
                model=str(payload.get("model") or self.config.model),
                usage=extract_usage(payload),
                latency_ms=latency_ms,
                truncated=_is_truncated(payload),
            )

    def complete_cached(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        cache: Any | None = None,
        effort: str | None = None,
    ) -> LlmResponse:
        """带磁盘缓存的调用；同样的模型+消息只真正请求一次。"""

        if cache is None:
            return self.complete(messages, effort=effort)

        effective_effort = effort or self.config.reasoning_effort
        key = cache.key(self.config.model, effective_effort, list(messages))
        hit = cache.get(key)
        if hit is not None:
            return LlmResponse(
                text=hit["text"],
                model=hit.get("model", self.config.model),
                usage=hit.get("usage", {}),
                latency_ms=0,
                cached=True,
                truncated=bool(hit.get("truncated")),
            )

        response = self.complete(messages, effort=effort)
        cache.put(
            key,
            {
                "text": response.text,
                "model": response.model,
                "usage": response.usage,
                "truncated": response.truncated,
            },
        )
        return response


    def stream(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        effort: str | None = None,
        cache: Any | None = None,
        on_delta: Callable[[str], None] | None = None,
    ) -> LlmResponse:
        """流式调用：每个增量文本立刻交给 ``on_delta``，返回值与 ``complete`` 等价。

        缓存命中时把整段文本一次性回调，终端表现为瞬间出现；只有真正发请求才
        逐片到达。重试只在还没有输出任何增量时进行，避免重复打印。
        """

        if not messages:
            raise ValueError("messages 不能为空")

        effective_effort = effort or self.config.reasoning_effort
        key: str | None = None
        if cache is not None:
            key = cache.key(self.config.model, effective_effort, list(messages))
            hit = cache.get(key)
            if hit is not None:
                if on_delta is not None:
                    on_delta(hit["text"])
                return LlmResponse(
                    text=hit["text"],
                    model=hit.get("model", self.config.model),
                    usage=hit.get("usage", {}),
                    latency_ms=0,
                    cached=True,
                    truncated=bool(hit.get("truncated")),
                )

        body = self._request_body(messages, effort, stream=True)
        headers = self._headers

        retry = 0
        timeout_retries = 0
        parts: list[str] = []
        model = self.config.model
        usage: dict[str, int] = {}
        truncated = False
        wire = self.config.resolved_wire_api
        started = time.monotonic()
        while True:
            try:
                for event in self._stream_transport(
                    self.config.endpoint, headers, body, self.config.timeout
                ):
                    if wire == "chat":
                        if "error" in event:
                            raise _failure_from_event(event)
                        # 网关忽略 stream 时回退成整包 JSON，事件里是完整 chat 响应。
                        if event.get("type") == "response.completed":
                            payload = event.get("response")
                            if isinstance(payload, Mapping):
                                failure = _failure_from_payload(
                                    payload, prefix="上游返回失败"
                                )
                                if failure is not None:
                                    raise failure
                                model = str(payload.get("model") or model)
                                usage = extract_usage(payload)
                                truncated = truncated or _is_truncated(payload)
                                if not parts:
                                    piece = extract_chat_text(
                                        payload, truncated=truncated
                                    )
                                    parts.append(piece)
                                    if on_delta is not None:
                                        on_delta(piece)
                            continue
                        for choice in event.get("choices") or []:
                            if not isinstance(choice, Mapping):
                                continue
                            delta = choice.get("delta")
                            piece = delta.get("content") if isinstance(delta, Mapping) else None
                            if isinstance(piece, str) and piece:
                                parts.append(piece)
                                if on_delta is not None:
                                    on_delta(piece)
                            # finish_reason=length 表示被 max_tokens 截断，文本照收但要标记。
                            if choice.get("finish_reason") == "length":
                                truncated = True
                        model = str(event.get("model") or model)
                        if isinstance(event.get("usage"), Mapping):
                            usage = extract_usage(event)
                        continue

                    kind = event.get("type")
                    if kind == "response.output_text.delta":
                        delta = event.get("delta")
                        if isinstance(delta, str) and delta:
                            parts.append(delta)
                            if on_delta is not None:
                                on_delta(delta)
                    elif kind == "response.completed":
                        payload = event.get("response")
                        if isinstance(payload, Mapping):
                            failure = _failure_from_payload(
                                payload, prefix="上游返回失败"
                            )
                            if failure is not None:
                                raise failure
                            model = str(payload.get("model") or model)
                            usage = extract_usage(payload)
                            truncated = truncated or _is_truncated(payload)
                            # 网关忽略 stream 时回退成整包 JSON，事件里是完整响应；
                            # 正常 SSE 已经通过 delta 累积过正文，不能再拼一次。
                            if not parts:
                                piece = extract_text(payload, truncated=truncated)
                                parts.append(piece)
                                if on_delta is not None:
                                    on_delta(piece)
                    elif kind in ("response.failed", "error"):
                        raise _failure_from_event(event)
                break
            except LlmRequestError as exc:
                # 已经吐过增量就不再重试，否则终端会出现重复答案。
                if not parts and _should_retry(
                    exc, retry, self.max_retries, timeout_retries
                ):
                    if exc.timeout:
                        timeout_retries += 1
                    self._sleep(2**retry)
                    retry += 1
                    continue
                raise

        text = "".join(parts).strip()
        if not text:
            if truncated:
                raise _missing_text_error({}, truncated=True)
            raise LlmRequestError("流式响应里没有文本", retryable=False)
        response = LlmResponse(
            text=text,
            model=model,
            usage=usage,
            latency_ms=int((time.monotonic() - started) * 1000),
            truncated=truncated,
        )
        if cache is not None and key is not None:
            cache.put(
                key,
                {
                    "text": response.text,
                    "model": response.model,
                    "usage": response.usage,
                    "truncated": response.truncated,
                },
            )
        return response


__all__ = [
    "API_KEY_ENV",
    "DEFAULT_BASE_URL",
    "DEFAULT_EFFORT",
    "DEFAULT_MODEL",
    "DEFAULT_REASONING_MAX_OUTPUT_TOKENS",
    "DEFAULT_TIMEOUT",
    "DEFAULT_WIRE_API",
    "LlmConfig",
    "LlmConfigError",
    "LlmError",
    "LlmRequestError",
    "LlmResponse",
    "ResponsesClient",
    "StreamTransport",
    "Transport",
    "WIRE_API_CHOICES",
    "extract_chat_text",
    "extract_text",
    "extract_usage",
    "parse_json",
    "parse_sse",
    "resolve_wire_api",
]
