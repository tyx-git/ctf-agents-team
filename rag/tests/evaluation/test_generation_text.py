"""Markdown 归一化：拒答识别、引用解析与事实去重都不该被格式标记带偏。"""

from __future__ import annotations

import pytest

from evaluation.generation import is_abstention, parse_citations, plain_text
from evaluation.generation.metrics import _fact_key


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "**canary** 默认开启，用 `system('/bin/sh')` 提权",
            "canary 默认开启，用 system('/bin/sh') 提权",
        ),
        (
            "步骤：\n```c\n# comment\n- item\nbuf[8] = 0;\n```\n完成 [1]",
            "步骤：\n# comment\n- item\nbuf[8] = 0;\n完成 [1]",
        ),
        (
            "## 结论\n> 注意\n- 第一条\n1. 第二条\n| a | b |\n|---|---|\n",
            "结论\n注意\n第一条\n第二条\n| a | b |",
        ),
        ("前文\n```\ncode", "前文\ncode"),
        ("***重点***", "重点"),
        ("[文档](https://x) 和 ![图](a.png)", "文档 和 图"),
        ("__libc_start_main", "__libc_start_main"),
        ("pop_rdi", "pop_rdi"),
        ("p*q==n", "p*q==n"),
        ("(flags7 & 0xF0) | (flags6 >> 4)", "(flags7 & 0xF0) | (flags6 >> 4)"),
        ("", ""),
    ],
)
def test_plain_text_folds_markdown_without_touching_code(
    raw: str, expected: str
) -> None:
    assert plain_text(raw) == expected


@pytest.mark.parametrize(
    "text",
    [
        "**NO_ANSWER**",
        "`NO_ANSWER`",
        "# NO_ANSWER",
        "- 证据不足",
        "**无法回答**",
        "```\nNO_ANSWER\n```",
    ],
)
def test_markdown_wrapped_abstention_is_detected(text: str) -> None:
    assert is_abstention(text) is True


@pytest.mark.parametrize(
    "text",
    [
        "**证据不足时先确认 libc 版本 [1]**",
        "先泄露 canary，再构造 ROP 链 [1]。",
        "无法回答这个问题，但可以先确认 libc 版本 [1]。",
    ],
)
def test_markdown_answer_with_conditions_is_not_abstention(text: str) -> None:
    assert is_abstention(text) is False


def test_parse_citations_ignores_fenced_code() -> None:
    text = "先看 [1]，然后\n```c\nbuf[8] = 0; // arr[3]\n```\n再验 [2]"

    assert parse_citations(text) == [1, 2]


def test_parse_citations_ignores_inline_code() -> None:
    assert parse_citations("用 `arr[3]` 越界，见 [2]") == [2]


def test_parse_citations_keeps_markdown_link_citation() -> None:
    assert parse_citations("[1](https://example.com) 的结论") == [1]


def test_fact_key_ignores_markdown_formatting() -> None:
    assert _fact_key("**canary** 默认开启。") == _fact_key("canary 默认开启")
    assert _fact_key("`sendline()` 自动追加 `\\n`") == _fact_key(
        "sendline() 自动追加 \\n"
    )
    assert _fact_key("[文档](https://x) 说可以") == _fact_key("文档 说可以")
