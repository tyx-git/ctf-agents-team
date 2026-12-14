"""api 门面的端到端测试：真实 LanceDB + stub provider。"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from api import api as api_module
from indexing.manifest import load_manifest
from support import build_tiny_index

_EXTRA_DOC = """---
title: Extra Doc
categories:
  - web
topics:
  - SSTI
signals:
  - ssti
load_when: 测试用
---
# Extra Doc

## SSTI 基础

`{{7*7}}` 回显 49 说明存在模板注入。
"""

_MISC_RECORD = (
    '{"challenge":"Misc","name":"Demo ROP","technique":"隐写",'
    '"status":"solved","experience":["先看文件头。"],'
    '"failed_attempts":[],"artifacts":{}}\n'
)


@pytest.fixture()
def tiny(tmp_path, monkeypatch):
    # created_at=None 让 build 用建库时刻：文件先写入、manifest 后落盘，
    # 这样“语料 mtime 晚于索引”这条过期判断天然为假。
    index_dir, manifest_path, provider = build_tiny_index(tmp_path, created_at=None)
    config = api_module.ApiConfig(
        index_dir=index_dir,
        manifest_path=manifest_path,
        model_dir=tmp_path / "model",
        exp_dir=tmp_path / "exp",
        knowledge_dir=tmp_path / "knowledge",
    )
    # search/update 会走 _provider；单测里换成 stub，避免加载 2GB ONNX 模型。
    monkeypatch.setattr(api_module, "_provider", lambda config: provider)
    api_module._invalidate(close=True)
    yield SimpleNamespace(api=api_module, config=config, root=tmp_path, provider=provider)
    api_module._invalidate(close=True)


def test_status_reports_index_and_freshness(tiny) -> None:
    payload = tiny.api.status(config=tiny.config)

    assert payload["ok"] is True
    assert payload["index"]["record_count"] == 2
    assert payload["index"]["chunk_count"] == 5
    assert payload["index"]["by_kind"] == {
        "record": 1,
        "access": 2,
        "fail": 1,
        "section": 1,
    }
    assert payload["index"]["fts"]["index_name"] == "fts_content"
    assert payload["freshness"]["stale"] is False
    assert payload["freshness"]["disk_knowledge_files"] == 1
    assert payload["model"]["present"] is False
    assert payload["warnings"] == []


def test_status_flags_stale_when_corpus_grows(tiny) -> None:
    (tiny.root / "knowledge" / "extra.md").write_text(_EXTRA_DOC, encoding="utf-8")

    payload = tiny.api.status(config=tiny.config)

    assert payload["ok"] is True
    assert payload["freshness"]["stale"] is True
    assert payload["freshness"]["disk_knowledge_files"] == 2
    assert payload["freshness"]["indexed_knowledge_records"] == 1
    assert "差 +1" in payload["freshness"]["reasons"][0]
    assert payload["warnings"]


def test_facets_lists_filter_values(tiny) -> None:
    payload = tiny.api.facets(config=tiny.config)

    assert payload["record_count"] == 2
    assert payload["chunk_count"] == 5
    challenges = {item["value"]: item for item in payload["challenges"]}
    assert challenges["Pwn"]["count"] == 1
    assert challenges["Pwn"]["source_types"] == ["exp"]
    assert challenges["web"]["count"] == 1
    assert challenges["web"]["source_types"] == ["knowledge"]
    statuses = {item["value"]: item["count"] for item in payload["statuses"]}
    assert statuses == {"": 1, "solved": 1}
    kinds = {item["value"]: item["count"] for item in payload["kinds"]}
    assert kinds == {"access": 2, "fail": 1, "record": 1, "section": 1}


def test_search_returns_record_hits(tiny) -> None:
    payload = tiny.api.search("Demo ROP", limit=3, config=tiny.config)

    assert payload["ok"] is True
    assert payload["mode"] == "records"
    assert payload["state"] == "grounded"
    assert payload["count"] >= 1
    top = payload["records"][0]
    assert top["record_id"] == "exp:pwn:demo-rop"
    assert top["source_type"] == "exp"
    assert top["challenge"] == "Pwn"
    assert top["exact_name"] is True
    assert top["chunks"]
    # 返回值必须能直接序列化给 CLI/MCP。
    assert json.loads(json.dumps(payload))["count"] == payload["count"]


def test_search_filters_can_narrow_results(tiny) -> None:
    payload = tiny.api.search("ret2libc JWT", limit=5, source_type="exp", config=tiny.config)

    assert payload["count"] >= 1
    assert {record["source_type"] for record in payload["records"]} == {"exp"}
    assert payload["filters"] == {"source_type": "exp"}

    knowledge = tiny.api.search(
        "ret2libc JWT", limit=5, challenge="web", config=tiny.config
    )
    assert {record["record_id"] for record in knowledge["records"]} == {"knowledge:demo"}
    # web 别名展开成 IN，不误伤 exp 的 CamelCase 分类。
    assert knowledge["filters"]["challenge"] == ["Web", "web"]


def test_search_failures_returns_negative_evidence(tiny) -> None:
    payload = tiny.api.search(
        "直接覆盖返回地址", failures=True, limit=3, config=tiny.config
    )

    assert payload["mode"] == "failures"
    assert payload["count"] >= 1
    record = payload["records"][0]
    assert record["record_id"] == "exp:pwn:demo-rop"
    assert record["source_type"] == "exp"
    attempts = record["attempts"]
    assert attempts
    assert "没有泄露 libc 基址" in attempts[0]["content"]


def test_search_rejects_invalid_arguments(tiny) -> None:
    cases = [
        ({"query": "  "}, "query 必须是非空字符串"),
        ({"query": "x", "limit": 0}, "limit 必须在 1..20 之间"),
        ({"query": "x", "limit": 21}, "limit 必须在 1..20 之间"),
        ({"query": "x", "challenge": "unknown"}, "未知 challenge"),
        ({"query": "x", "source_type": "db"}, "source_type 只能是"),
        ({"query": "x", "kind": "other"}, "kind 只能是"),
    ]
    for kwargs, message in cases:
        query = kwargs.pop("query")
        with pytest.raises(tiny.api.RagApiError) as excinfo:
            tiny.api.search(query, config=tiny.config, **kwargs)
        assert excinfo.value.code == "invalid_argument"
        assert message in str(excinfo.value)

    with pytest.raises(tiny.api.RagApiError, match="failures=true"):
        tiny.api.search("x", failures=True, kind="access", config=tiny.config)


def test_get_record_by_id_and_name(tiny) -> None:
    by_id = tiny.api.get_record("exp:pwn:demo-rop", config=tiny.config)

    assert by_id["found"] is True
    record = by_id["record"]
    assert record["name"] == "Demo ROP"
    assert record["technique"] == "ret2libc + 格式化字符串"
    assert [chunk["kind"] for chunk in record["chunks"]] == [
        "record",
        "access",
        "access",
        "fail",
    ]
    fail = record["chunks"][-1]
    assert fail["approach"] == "直接覆盖返回地址"
    assert fail["why_failed"] == "没有泄露 libc 基址"
    assert fail["lesson"] == "先泄露再覆盖"

    by_name = tiny.api.get_record(name="demo rop", config=tiny.config)
    assert by_name["found"] is True
    assert by_name["record"]["record_id"] == "exp:pwn:demo-rop"

    missing = tiny.api.get_record(record_id="exp:pwn:nope", config=tiny.config)
    assert missing["found"] is False
    assert "记录不存在" in missing["warnings"][0]


def test_get_record_reports_ambiguous_names(tiny) -> None:
    misc_dir = tiny.root / "exp" / "misc"
    misc_dir.mkdir()
    (misc_dir / "misc.jsonl").write_text(_MISC_RECORD, encoding="utf-8")
    tiny.api.update(config=tiny.config)

    payload = tiny.api.get_record(name="Demo ROP", config=tiny.config)

    assert payload["found"] is False
    assert payload["ambiguous"] is True
    assert {item["record_id"] for item in payload["candidates"]} == {
        "exp:misc:demo-rop",
        "exp:pwn:demo-rop",
    }


def test_check_reports_pending_changes_without_writing(tiny) -> None:
    (tiny.root / "knowledge" / "extra.md").write_text(_EXTRA_DOC, encoding="utf-8")

    payload = tiny.api.check(config=tiny.config)

    assert payload["ok"] is True
    assert payload["changed"] is True
    assert payload["added_records"] == 1
    assert payload["added_chunks"] == 1
    assert payload["pending_embed_chunks"] == 1
    assert "promoted" not in payload
    # check 纯只读：manifest 未被改动。
    assert load_manifest(tiny.config.manifest_path).counts["record_count"] == 2


def test_check_reports_no_change_on_fresh_index(tiny) -> None:
    payload = tiny.api.check(config=tiny.config)

    assert payload["ok"] is True
    assert payload["changed"] is False
    assert payload["pending_embed_chunks"] == 0
    assert payload["added_records"] == 0
    assert payload["deleted_records"] == 0


def test_update_writes_without_dry_run_flag(tiny) -> None:
    (tiny.root / "knowledge" / "extra.md").write_text(_EXTRA_DOC, encoding="utf-8")

    applied = tiny.api.update(config=tiny.config)
    assert applied["changed"] is True
    assert applied["promoted"] is True
    assert applied["embedded_chunks"] == 1
    assert "dry_run" not in applied
    assert load_manifest(tiny.config.manifest_path).counts["record_count"] == 3

    status_payload = tiny.api.status(config=tiny.config)
    assert status_payload["freshness"]["stale"] is False
    assert status_payload["index"]["record_count"] == 3
    assert tiny.api.facets(config=tiny.config)["record_count"] == 3


def test_check_reports_missing_index_as_index_missing(tiny) -> None:
    """索引目录被移走时，check 报 index_missing 而不是 check_failed。"""

    broken = tiny.config.__class__(
        **{
            **tiny.config.__dict__,
            "index_dir": tiny.root / "moved-away" / "lancedb",
        }
    )

    with pytest.raises(tiny.api.RagApiError) as excinfo:
        tiny.api.check(config=broken)
    assert excinfo.value.code == "index_missing"
    assert not broken.index_dir.exists()


def test_update_reports_mismatch_as_index_mismatch(tiny, monkeypatch) -> None:
    """provider 与 manifest 维度不一致时，update 报 index_mismatch。"""

    from support import StubEmbeddingProvider

    monkeypatch.setattr(
        api_module, "_provider", lambda config: StubEmbeddingProvider(dim=16)
    )

    with pytest.raises(tiny.api.RagApiError) as excinfo:
        tiny.api.update(config=tiny.config)
    assert excinfo.value.code == "index_mismatch"


def test_missing_index_is_reported(tiny) -> None:
    broken = tiny.config.__class__(
        **{
            **tiny.config.__dict__,
            "manifest_path": tiny.root / "nope.json",
        }
    )

    payload = tiny.api.status(config=broken)
    assert payload["ok"] is False
    assert payload["warnings"]

    with pytest.raises(tiny.api.RagApiError) as excinfo:
        tiny.api.facets(config=broken)
    assert excinfo.value.code == "index_missing"


def test_table_name_mismatch_is_reported(tiny) -> None:
    broken = tiny.config.__class__(
        **{**tiny.config.__dict__, "table_name": "other"}
    )

    with pytest.raises(tiny.api.RagApiError) as excinfo:
        tiny.api.search("ret2libc", config=broken)
    assert excinfo.value.code == "index_mismatch"


def test_search_reports_missing_model(tmp_path) -> None:
    api_module._invalidate(close=True)
    index_dir, manifest_path, _provider = build_tiny_index(tmp_path)
    config = api_module.ApiConfig(
        index_dir=index_dir,
        manifest_path=manifest_path,
        model_dir=tmp_path / "missing-model",
        exp_dir=tmp_path / "exp",
        knowledge_dir=tmp_path / "knowledge",
    )

    with pytest.raises(api_module.RagApiError) as excinfo:
        api_module.search("ret2libc", config=config)
    assert excinfo.value.code == "model_missing"
