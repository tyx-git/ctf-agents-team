"""``python -m api`` 的命令行语义：``check`` 只读报告差异，``update`` 真正写盘。"""

from __future__ import annotations

import io
import json

import pytest

import term
from api import __main__ as cli

_CHECK_PAYLOAD = {
    "changed": False,
    "table": "chunks",
    "record_count": 0,
    "chunk_count": 0,
    "added_records": 0,
    "updated_records": 0,
    "deleted_records": 0,
    "unchanged_records": 0,
    "added_chunks": 0,
    "updated_chunks": 0,
    "deleted_chunks": 0,
    "unchanged_chunks": 0,
    "pending_embed_chunks": 0,
    "reused_chunks": 0,
    "warnings": [],
}

_CHECK_CHANGED_PAYLOAD = {
    "changed": True,
    "table": "chunks",
    "record_count": 1334,
    "chunk_count": 23568,
    "added_records": 0,
    "updated_records": 241,
    "deleted_records": 0,
    "unchanged_records": 1093,
    "added_chunks": 297,
    "updated_chunks": 0,
    "deleted_chunks": 7,
    "unchanged_chunks": 23271,
    "pending_embed_chunks": 297,
    "reused_chunks": 23271,
    "warnings": [
        "exp/forensics/forensics.jsonl: empty file",
        "knowledge/ctfd-navigation.md:18: title 'CTFd Platform Navigation' "
        "differs from H1 'CTFd Platform Navigation (No Browser)'",
    ],
}

_UPDATE_PAYLOAD = {
    "changed": False,
    "promoted": False,
    "table": "chunks",
    "record_count": 0,
    "chunk_count": 0,
    "added_records": 0,
    "updated_records": 0,
    "deleted_records": 0,
    "unchanged_records": 0,
    "added_chunks": 0,
    "updated_chunks": 0,
    "deleted_chunks": 0,
    "unchanged_chunks": 0,
    "embedded_chunks": 0,
    "reused_chunks": 0,
    "warnings": [],
}


@pytest.fixture()
def calls(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    """拦截真正的 check/update，只记录各自被调用的次数。"""

    recorded = {"check": 0, "update": 0}

    def fake_check(*, config: object) -> dict:
        recorded["check"] += 1
        return dict(_CHECK_PAYLOAD)

    def fake_update(*, config: object) -> dict:
        recorded["update"] += 1
        return dict(_UPDATE_PAYLOAD)

    monkeypatch.setattr(cli, "check", fake_check)
    monkeypatch.setattr(cli, "update", fake_update)
    monkeypatch.setattr(cli, "_config", lambda args: object())
    monkeypatch.setattr(cli, "configure_logging", lambda: None)
    return recorded


def test_check_is_read_only_command(calls: dict[str, int], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["check", "--json"]) == 0
    assert calls == {"check": 1, "update": 0}
    out = capsys.readouterr().out
    assert '"pending_embed_chunks": 0' in out
    assert '"promoted"' not in out


def test_update_writes_by_default(calls: dict[str, int], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["update", "--json"]) == 0
    assert calls == {"check": 0, "update": 1}
    out = capsys.readouterr().out
    assert '"promoted": false' in out
    assert '"dry_run"' not in out


def test_update_has_no_dry_run_flag() -> None:
    parser = cli._parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["update", "--dry-run"])


def _run_check(monkeypatch: pytest.MonkeyPatch, *, coloured: bool) -> str:
    """用同一个 check payload 跑一次，返回 stdout；coloured 时强制开色。"""

    monkeypatch.setattr(cli, "check", lambda *, config: dict(_CHECK_CHANGED_PAYLOAD))
    monkeypatch.setattr(cli, "_config", lambda args: object())
    monkeypatch.setattr(cli, "configure_logging", lambda: None)
    if coloured:
        monkeypatch.setattr(
            cli.term,
            "make_console",
            lambda stream, enabled=None: term.Console(stream, enabled=True),
        )

    import io
    from contextlib import redirect_stdout

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        assert cli.main(["check"]) == 0
    return buffer.getvalue()


def test_check_human_output_is_plain_on_pipes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_check(monkeypatch, coloured=False)

    assert "\x1b[" not in out
    assert "+297" in out and "~241" in out and "-7" in out
    assert out.count("! ") == 2


def test_check_colour_only_decorates(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plain = _run_check(monkeypatch, coloured=False)
    capsys.readouterr()
    coloured = _run_check(monkeypatch, coloured=True)

    assert "\x1b[" in coloured
    assert term.strip_ansi(coloured) == plain


def test_json_output_never_carries_ansi(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "check", lambda *, config: dict(_CHECK_CHANGED_PAYLOAD))
    monkeypatch.setattr(cli, "_config", lambda args: object())
    monkeypatch.setattr(cli, "configure_logging", lambda: None)
    # 即使输出流像终端，--json 也必须强制无色。
    monkeypatch.setattr(
        cli.term,
        "make_console",
        lambda stream, enabled=None: term.Console(stream, enabled=True),
    )

    import io
    from contextlib import redirect_stdout

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        assert cli.main(["check", "--json"]) == 0
    out = buffer.getvalue()

    assert "\x1b[" not in out
    assert json.loads(out)["pending_embed_chunks"] == 297


def test_warning_prefix_is_highlighted_separately(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    out = _run_check(monkeypatch, coloured=True)

    # ``!`` 用亮黄警告色，位置用 #cccccc，消息体压成 #626161。
    assert "\x1b[93m!\x1b[0m" in out
    assert "\x1b[38;2;204;204;204mexp/forensics/forensics.jsonl\x1b[0m:" in out
    assert "\x1b[38;2;98;97;97m title 'CTFd Platform Navigation'" in out
    assert "exp/forensics/forensics.jsonl" in term.strip_ansi(out)


def test_warning_body_is_dimmed_but_title_quotes_stay_in_it() -> None:
    """警告消息体（含 title/H1 引号段）整体为 #626161，不做局部强调。"""

    payload = {
        "changed": False,
        "record_count": 0,
        "chunk_count": 0,
        "warnings": ["knowledge/x.md:18: title 'A' differs from H1 'B'"],
    }
    buffer = io.StringIO()
    cli._print_check(payload, term.Console(buffer, enabled=True))
    text = buffer.getvalue()

    assert "\033[38;2;98;97;97m title 'A' differs from H1 'B'\033[0m" in text


def test_record_body_stays_default_but_status_keeps_semantic_colour() -> None:
    """题名、正文、chunk 标签保持终端默认色，状态与失败证据才上色。"""

    payload = {
        "found": True,
        "warnings": [],
        "record": {
            "record_id": "r", "source_type": "exp", "name": "Demo Challenge",
            "challenge": "Web", "status": "partial", "technique": "a + b",
            "source_path": "exp/web/web.jsonl", "source_line": 3,
            "chunks": [{"kind": "record", "content": "body"},
                       {"kind": "fail", "content": "oops"}],
        },
    }
    buffer = io.StringIO()
    cli._print_record(payload, term.Console(buffer, enabled=True))
    out = buffer.getvalue()

    assert out.startswith("Demo Challenge \033[2m(r)")
    assert "[record] body" in out
    assert "\033[93m[fail]\033[0m" in out
    assert "\033[93mpartial\033[0m" in out
    assert "\033[38;2;204;204;204mexp/web/web.jsonl:3\033[0m" in out
    assert "38;2;98;97;97" not in out


def test_status_missing_keeps_dash_prefix() -> None:
    """status 的缺失分支历史上用 ``- `` 而不是 ``! ``，着色不能顺带改掉它。"""

    payload = {
        "index": {"exists": False, "index_dir": "d", "manifest_path": "m",
                  "table": "chunks"},
        "warnings": ["索引不存在：m"],
    }
    buffer = io.StringIO()
    cli._print_status(payload, term.Console(buffer, enabled=False))

    assert buffer.getvalue().splitlines()[1] == "- 索引不存在：m"


def test_search_state_has_semantic_colour() -> None:
    payload = {
        "mode": "records", "state": "insufficient_evidence", "count": 0,
        "records": [], "warnings": [],
    }
    buffer = io.StringIO()
    cli._print_search(payload, term.Console(buffer, enabled=True))

    # insufficient_evidence 走亮黄粗，而不是退化的暗色。
    assert "\033[1;93minsufficient_evidence\033[0m" in buffer.getvalue()
