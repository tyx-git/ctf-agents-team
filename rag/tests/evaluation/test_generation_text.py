"""Markdown 归一化：拒答识别、引用解析与事实去重都不该被格式标记带偏。"""

from __future__ import annotations

import pytest

from evaluation.generation import is_abstention, parse_citations, plain_text
from evaluation.generation import judge_text, strip_citations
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
    ("raw", "expected"),
    [
        ("List<String> 作为参数", "List<String> 作为参数"),
        (
            "HashMap<String, Integer> map = new HashMap<>()",
            "HashMap<String, Integer> map = new HashMap<>()",
        ),
        ("if (a<b>c) 三元表达式", "if (a<b>c) 三元表达式"),
        ("echo <flag> > /tmp/x", "echo <flag> > /tmp/x"),
        # 反引号按既有规则折掉，但标签内容必须保留。
        (
            "payload `<img src=x onerror=alert(1)>` 触发",
            "payload <img src=x onerror=alert(1)> 触发",
        ),
        ("lib/<abi>/assets 是 native 库目录", "lib/<abi>/assets 是 native 库目录"),
        ("adb shell run-as <pkg> 才能读写", "adb shell run-as <pkg> 才能读写"),
    ],
)
def test_plain_text_preserves_angle_brackets_in_technical_text(
    raw: str, expected: str
) -> None:
    assert plain_text(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("<b>重点</b>", "重点"),
        ("<code>buf[8]</code> 越界", "buf[8] 越界"),
        ("<b><i>嵌套</i></b>", "嵌套"),
        ("<script>alert(1)</script>", "<script>alert(1)</script>"),
    ],
)
def test_plain_text_folds_only_paired_format_tags(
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


@pytest.mark.parametrize(
    "text",
    [
        "无法确定 libc 版本，建议改用 ret2dlresolve。",
        "证据不足，建议检查 /proc/self/maps。",
        "没有足够信息判断 flag，但可以尝试爆破。",
    ],
)
def test_refusal_with_actionable_advice_is_not_abstention(text: str) -> None:
    assert is_abstention(text) is False


@pytest.mark.parametrize(
    "text",
    [
        "证据不足",
        "证据不足，无法回答。",
        "无法确定，需要更多信息。",
        "没有足够证据，无法确定 libc 版本。",
    ],
)
def test_pure_refusal_without_advice_stays_abstention(text: str) -> None:
    assert is_abstention(text) is True


def test_advice_detection_ignores_markdown() -> None:
    assert is_abstention("**证据不足，建议检查 /proc/self/maps。**") is False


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


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("canary 先泄露 [1]。", "canary 先泄露。"),
        ("ROP 链 [1][2]，x86_64 调 system。", "ROP 链，x86_64 调 system。"),
        ("结论 [3]。", "结论。"),
    ],
)
def test_strip_citations_removes_reference_markers(raw: str, expected: str) -> None:
    assert strip_citations(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "用 buf[8] 越界",
        "chunks[0] 改成 chunks-0x18",
        "header[4]*16384",
        "adb shell run-as <pkg>",
        "fd/bk 指向取 chunks-0x18 与 chunks-0x10，unlink 后 chunks[0] 改写",
    ],
)
def test_strip_citations_keeps_array_subscripts(raw: str) -> None:
    assert strip_citations(raw) == raw


def test_judge_text_folds_markdown_and_citations() -> None:
    assert judge_text("`arr[3]` 越界，见 [2]") == "arr[3] 越界，见"
    assert judge_text("**canary** 先泄露 [1]。") == "canary 先泄露。"


def test_fact_key_ignores_citations_but_keeps_subscripts() -> None:
    assert _fact_key("canary 先泄露 [1]") == _fact_key("canary 先泄露")
    assert _fact_key("chunks[0] 改成") != _fact_key("chunks 改成")
