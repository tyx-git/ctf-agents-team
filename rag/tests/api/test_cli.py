"""``python -m api`` 的命令行语义：``check`` 只读报告差异，``update`` 真正写盘。"""

from __future__ import annotations

import pytest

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
