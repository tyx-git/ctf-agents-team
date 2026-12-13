"""工具层测试：不依赖 MCP SDK，直接调用六个 handler。

夹具用 ``rag/tests/support.py`` 造一个 2 记录 / 5 chunk 的临时索引，
并把 api 的 provider 换成 stub，避免加载 2GB 模型。
"""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from src import tools
from support import build_tiny_index


@pytest.fixture()
def tiny(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """建临时索引并让 api 默认配置指向它。"""

    index_dir, manifest_path, provider = build_tiny_index(tmp_path, created_at=None)
    _use_env(monkeypatch, tmp_path, index_dir=index_dir, manifest_path=manifest_path)
    api_module = importlib.import_module("api.api")
    monkeypatch.setattr(api_module, "_provider", lambda config: provider)
    api_module._invalidate(close=True)
    yield tmp_path
    api_module._invalidate(close=True)


def _use_env(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    *,
    index_dir: Path,
    manifest_path: Path,
) -> None:
    monkeypatch.setenv("CTFRAG_INDEX_DIR", str(index_dir))
    monkeypatch.setenv("CTFRAG_MANIFEST", str(manifest_path))
    monkeypatch.setenv("CTFRAG_EXP_DIR", str(root / "exp"))
    monkeypatch.setenv("CTFRAG_KNOWLEDGE_DIR", str(root / "knowledge"))
    monkeypatch.setenv("CTFRAG_MODEL", str(root / "bge-m3"))


def test_status_reports_index_and_freshness(tiny: Path) -> None:
    payload = tools.status()

    assert payload["ok"] is True
    assert payload["index"]["record_count"] == 2
    assert payload["index"]["chunk_count"] == 5
    assert payload["index"]["by_kind"] == {
        "access": 2,
        "fail": 1,
        "record": 1,
        "section": 1,
    }
    assert payload["freshness"]["stale"] is False


def test_facets_lists_filter_values(tiny: Path) -> None:
    payload = tools.facets()

    assert payload["ok"] is True
    assert payload["record_count"] == 2
    assert payload["challenges"] == [
        {"value": "Pwn", "count": 1, "source_types": ["exp"]},
        {"value": "web", "count": 1, "source_types": ["knowledge"]},
    ]
    assert payload["statuses"] == [
        {"value": "", "count": 1},
        {"value": "solved", "count": 1},
    ]
    assert [item["value"] for item in payload["kinds"]] == [
        "access",
        "fail",
        "record",
        "section",
    ]


def test_search_returns_grounded_record(tiny: Path) -> None:
    payload = tools.search("Demo ROP")

    assert payload["ok"] is True
    assert payload["state"] == "grounded"
    top = payload["records"][0]
    assert top["record_id"] == "exp:pwn:demo-rop"
    assert top["exact_name"] is True
    assert top["source_path"] == "exp/pwn/pwn.jsonl"


def test_search_status_filter(tiny: Path) -> None:
    """search 的 status 过滤参数仍叫 status，不能因同名函数而改名。"""

    payload = tools.search("Demo ROP", status="solved")

    assert payload["ok"] is True
    assert payload["filters"] == {"status": "solved"}


def test_search_failures_returns_attempts(tiny: Path) -> None:
    payload = tools.search("libc 基址", failures=True)

    assert payload["ok"] is True
    assert payload["mode"] == "failures"
    assert "state" not in payload
    attempt = payload["records"][0]["attempts"][0]
    assert "没有泄露 libc 基址" in attempt["content"]
    assert attempt["sources"]


def test_search_rejects_kind_with_failures(tiny: Path) -> None:
    payload = tools.search("libc", kind="access", failures=True)

    assert payload["ok"] is False
    assert payload["error"]["code"] == "invalid_argument"


def test_get_record_by_name_exposes_attempts(tiny: Path) -> None:
    payload = tools.get_record(name="demo rop")

    assert payload["ok"] is True
    assert payload["found"] is True
    record = payload["record"]
    assert record["record_id"] == "exp:pwn:demo-rop"
    assert [chunk["kind"] for chunk in record["chunks"]] == [
        "record",
        "access",
        "access",
        "fail",
    ]
    failed = record["chunks"][3]
    assert failed["approach"] == "直接覆盖返回地址"
    assert failed["why_failed"] == "没有泄露 libc 基址"
    assert failed["lesson"] == "先泄露再覆盖"


def test_get_record_without_selector_is_structured_error(tiny: Path) -> None:
    payload = tools.get_record()

    assert payload["ok"] is False
    assert payload["error"]["code"] == "invalid_argument"
    assert "至少给一个" in payload["error"]["message"]


def test_check_reports_no_changes(tiny: Path) -> None:
    payload = tools.check()

    assert payload["ok"] is True
    assert payload["changed"] is False
    assert payload["pending_embed_chunks"] == 0
    assert payload["record_count"] == 2
    assert "promoted" not in payload


def test_update_writes_without_arguments(tiny: Path) -> None:
    payload = tools.update()

    assert payload["ok"] is True
    assert payload["changed"] is False
    assert payload["promoted"] is False
    assert payload["record_count"] == 2
    assert "dry_run" not in payload


def test_missing_index_error_is_returned_as_dict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_env(
        monkeypatch,
        tmp_path,
        index_dir=tmp_path / "absent" / "lancedb",
        manifest_path=tmp_path / "absent" / "manifest.json",
    )

    payload = tools.search("jwt")

    assert payload["ok"] is False
    assert payload["error"]["code"] == "index_missing"


def test_bootstrap_failure_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CTFRAG_SRC", str(tmp_path / "nowhere"))

    payload = tools.status()

    assert payload["ok"] is False
    assert payload["error"]["code"] == "bootstrap_failed"
    assert "CTFRAG_SRC" in payload["error"]["message"]
