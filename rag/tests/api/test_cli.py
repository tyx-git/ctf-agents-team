"""``python -m api`` 的命令行语义：update 默认写盘，``--dry-run`` 才是预演。"""

from __future__ import annotations

import pytest

from api import __main__ as cli


@pytest.fixture()
def calls(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """拦截真正的 update，只记录传进来的 dry_run。"""

    recorded: list[bool] = []

    def fake_update(*, dry_run: bool, config: object) -> dict:
        recorded.append(dry_run)
        return {
            "dry_run": dry_run,
            "changed": False,
            "promoted": False,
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
        }

    monkeypatch.setattr(cli, "update", fake_update)
    monkeypatch.setattr(cli, "_config", lambda args: object())
    monkeypatch.setattr(cli, "configure_logging", lambda: None)
    return recorded


def test_update_applies_by_default(calls: list[bool], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["update", "--json"]) == 0
    assert calls == [False]
    # 结构化输出也要如实反映“这是真跑”
    assert '"dry_run": false' in capsys.readouterr().out


def test_update_dry_run_flag(calls: list[bool], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["update", "--dry-run", "--json"]) == 0
    assert calls == [True]
    assert '"dry_run": true' in capsys.readouterr().out
