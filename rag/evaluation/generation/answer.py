"""在检索证据的约束下生成答案：拼上下文、调模型、解析引用与拒答。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

from .context import ContextBundle, build_context, parse_citations, plain_text
from .prompts import ABSTAIN_TOKEN, answer_messages

_ABSTAIN_PREFIX = re.compile(
    r"^(?:无法回答|无法确定|证据不足|没有足够的?(?:证据|信息)|未找到相关|找不到相关)"
)
# 带条件词或引用编号的短句通常是在“继续作答”，不是拒答。
# 例如“证据不足时先确认 libc 版本 [1]”是有效回答，不能当成 NO_ANSWER 清空。
_CONDITIONAL_MARKER = re.compile(r"时|如果|若|当|则|先|的话")
# 拒答开头 + 可执行建议（建议改用/可以尝试/应先检查…）属于有信息量的负向回答，
# 不是 NO_ANSWER：清空会把有效建议从判分里丢掉，并抬高误拒率。
_ADVICE_MARKER = re.compile(
    r"建议|推荐|应该|应当|可以(?:尝试|先|改用|检查|参考|用|换)|尝试|改用|换成|换个|"
    r"请(?:先)?(?:检查|确认|提供|补充)"
)
_CITATION_MARKER = re.compile(r"\[\d+\]")
_TRIM_CHARS = " \t\r\n。．.!！?？,，;；:："


@dataclass(frozen=True)
class GeneratedAnswer:
    """一次生成的产物；``early_abstain`` 表示检索层已判无答案，未调用模型。"""

    query: str
    answer: str
    citations: tuple[int, ...]
    state: str
    abstained: bool
    early_abstain: bool
    context: ContextBundle
    usage: dict[str, int]
    latency_ms: int
    model: str = ""
    truncated: bool = False


def is_abstention(text: str) -> bool:
    """判断模型输出是否为拒答。

    只认四种情况：剥掉首尾标点后恰好是 ``NO_ANSWER``；很短的纯拒答句；
    或以拒答短语开头、且不含引用编号/条件词/可执行建议的短句。
    长度阈值与条件词/建议检查一起用来避免把“证据不足时先确认 libc 版本 [1]”
    “证据不足，建议检查 /proc/self/maps”这类有信息量的负向回答误判成拒答。
    Markdown 标记（加粗、反引号、标题、列表符号）先由 :func:`plain_text` 折叠，
    因此 ``**NO_ANSWER**`` 与 ```` ```NO_ANSWER``` ```` 也能识别。
    """

    stripped = plain_text(text or "").strip(_TRIM_CHARS)
    if not stripped:
        return False
    if stripped.upper() == ABSTAIN_TOKEN:
        return True
    if len(stripped) > 40:
        return False
    if _CITATION_MARKER.search(stripped):
        return False
    if _CONDITIONAL_MARKER.search(stripped) or _ADVICE_MARKER.search(stripped):
        return False
    return bool(_ABSTAIN_PREFIX.match(stripped))


def generate_answer(
    query: str,
    result: Any,
    client: Any,
    *,
    cache: Any | None = None,
    max_records: int = 5,
    max_chunks: int = 2,
    max_chars: int = 6000,
    effort: str | None = None,
    force: bool = False,
    on_delta: Callable[[str], None] | None = None,
) -> GeneratedAnswer:
    """生成一条答案。

    默认在检索判 ``no_answer`` 时直接拒答、不花 token；``force=True`` 会无视检索
    闸门、总是让模型带着证据（或"（无可用证据）"）作答。评测层固定用 ``force=True``：
    检索闸门属于 L2，L3 只测生成层会不会编、会不会说不知道。
    ``on_delta`` 非空时走流式请求，模型每产生一段文本就回调一次。
    """

    context = build_context(
        result, max_records=max_records, max_chunks=max_chunks, max_chars=max_chars
    )
    state = context.state

    if state == "no_answer" and not force:
        return GeneratedAnswer(
            query=query,
            answer="",
            citations=(),
            state=state,
            abstained=True,
            early_abstain=True,
            context=context,
            usage={},
            latency_ms=0,
        )

    if not context.evidence and not force:
        return GeneratedAnswer(
            query=query,
            answer="",
            citations=(),
            state=state,
            abstained=True,
            early_abstain=True,
            context=context,
            usage={},
            latency_ms=0,
        )

    messages = answer_messages(query, context.text or "（无可用证据）")
    if on_delta is not None:
        response = client.stream(
            messages, cache=cache, effort=effort, on_delta=on_delta
        )
    else:
        response = client.complete_cached(messages, cache=cache, effort=effort)
    text = response.text.strip()
    abstained = is_abstention(text)
    return GeneratedAnswer(
        query=query,
        answer="" if abstained else text,
        citations=() if abstained else tuple(parse_citations(text)),
        state=state,
        abstained=abstained,
        early_abstain=False,
        context=context,
        usage=dict(response.usage),
        latency_ms=response.latency_ms,
        model=response.model,
        # 截断时答案仍是半截，但必须让评测层知道，否则会当成完整答案判分。
        truncated=bool(getattr(response, "truncated", False)),
    )


__all__ = ["GeneratedAnswer", "generate_answer", "is_abstention"]
