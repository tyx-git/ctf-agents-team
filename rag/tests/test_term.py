"""终端呈现层：样式往返、自动开关与零值压暗。"""

from __future__ import annotations

import io

import pytest

import term


class _FakeStream(io.StringIO):
    """可控的 isatty，用来模拟交互终端与非终端。"""

    def __init__(self, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_paint_roundtrips_through_strip_ansi() -> None:
    console = term.Console(io.StringIO(), enabled=True)

    colored = console.paint("索引 ok", "ok")

    assert colored != "索引 ok"
    assert term.strip_ansi(colored) == "索引 ok"


def test_disabled_console_returns_text_verbatim() -> None:
    console = term.Console(io.StringIO(), enabled=False)

    assert console.paint("records", "label") == "records"
    assert console.paint_count("+", 3, "added") == "+3"
    assert term.strip_ansi(console.paint("x", "error")) == "x"


def test_strip_ansi_removes_nested_sequences() -> None:
    assert term.strip_ansi("\033[1;32mok\033[0m \033[2m-\033[0m") == "ok -"


def test_unknown_token_is_left_plain() -> None:
    console = term.Console(io.StringIO(), enabled=True)

    assert console.paint("raw", "not-a-token") == "raw"


def test_paint_count_dims_zero_and_colours_non_zero(capsys: pytest.CaptureFixture[str]) -> None:
    console = term.Console(io.StringIO(), enabled=True)

    zero = console.paint_count("+", 0, "added")
    changed = console.paint_count("-", 7, "deleted")

    assert term.strip_ansi(zero) == "+0"
    assert term.strip_ansi(changed) == "-7"
    # 零值走 dim，非零值走删除色（红）。
    assert "\033[2m" in zero
    assert "\033[31m" in changed


def test_supports_color_follows_isatty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(term, "_enable_windows_vt", lambda stream: True)
    monkeypatch.setattr(term.os, "name", "posix")

    assert term.supports_color(_FakeStream(tty=True)) is True
    assert term.supports_color(_FakeStream(tty=False)) is False


def test_supports_color_treats_broken_isatty_as_pipe() -> None:
    class Broken(io.StringIO):
        def isatty(self) -> bool:
            raise OSError("boom")

    assert term.supports_color(Broken()) is False


def test_console_defaults_to_stream_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(term, "_enable_windows_vt", lambda stream: True)
    monkeypatch.setattr(term.os, "name", "posix")

    assert term.Console(_FakeStream(tty=True)).enabled is True
    assert term.Console(_FakeStream(tty=False)).enabled is False


def test_environment_variables_do_not_change_the_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """开关只看 isatty：NO_COLOR/TERM/FORCE_COLOR 一律不参与。"""

    monkeypatch.setattr(term, "_enable_windows_vt", lambda stream: True)
    monkeypatch.setattr(term.os, "name", "posix")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "dumb")
    assert term.supports_color(_FakeStream(tty=True)) is True

    monkeypatch.setenv("FORCE_COLOR", "1")
    assert term.supports_color(_FakeStream(tty=False)) is False


def test_write_line_targets_its_own_stream() -> None:
    stream = io.StringIO()
    console = term.Console(stream, enabled=False)

    console.write_line("hello", flush=True)

    assert stream.getvalue() == "hello\n"
