"""全量 build 集成测试：临时语料 -> LanceDB -> manifest。"""

from __future__ import annotations

from pathlib import Path

import lancedb

from support import StubEmbeddingProvider
from indexing.build import build_index
from indexing.manifest import load_manifest

EXP_JSONL = (
    '{"challenge":"Pwn","name":"Demo ROP",'
    '"technique":"ret2libc + leak","status":"solved",'
    '"experience":["先泄露 libc 地址。","用 one_gadget 定位。","最后调用 system。"],'
    '"failed_attempts":['
    '{"approach":"直接覆盖返回地址","why_failed":"没有泄露 libc 基址",'
    '"lesson":"先泄露再覆盖"},'
    '{"approach":"用 sendline 发送 payload","why_failed":"多了一个换行",'
    '"lesson":"需要精确控制字节"}],'
    '"artifacts":{"offset":64}}\n'
)

KNOWLEDGE_MD = """---
title: Demo Doc
categories:
  - web
topics:
  - JWT
signals:
  - jwt
load_when: 测试用
---
# Demo Doc

## 算法混淆

先看 `alg` 字段，再尝试 `none`。
"""


def _write_corpus(root: Path) -> tuple[Path, Path]:
    exp_dir = root / "exp"
    (exp_dir / "pwn").mkdir(parents=True)
    (exp_dir / "pwn" / "pwn.jsonl").write_text(EXP_JSONL, encoding="utf-8")

    knowledge_dir = root / "knowledge"
    knowledge_dir.mkdir()
    (knowledge_dir / "demo.md").write_text(KNOWLEDGE_MD, encoding="utf-8")
    return exp_dir, knowledge_dir


def test_build_writes_table_and_manifest(tmp_path: Path) -> None:
    exp_dir, knowledge_dir = _write_corpus(tmp_path)
    index_dir = tmp_path / "lancedb"
    manifest_path = tmp_path / "index_manifest.json"
    provider = StubEmbeddingProvider(dim=8)

    result = build_index(
        exp_dir=exp_dir,
        knowledge_dir=knowledge_dir,
        index_dir=index_dir,
        manifest_path=manifest_path,
        provider=provider,
        created_at="2026-12-04T00:00:00+00:00",
    )

    assert result.record_count == 2
    assert result.chunk_count == 7
    assert result.warnings == ()
    manifest = load_manifest(manifest_path)
    assert manifest.schema_version == 2
    assert manifest.fts is not None
    assert manifest.fts.index_name == "fts_content"
    assert manifest.fts.tokenizer == "icu"
    assert manifest.table == "chunks"
    assert manifest.counts["by_source"] == {"exp": 6, "knowledge": 1}
    assert manifest.counts["by_kind"] == {
        "access": 3,
        "fail": 2,
        "record": 1,
        "section": 1,
    }
    assert manifest.embedding.dim == 8
    assert set(manifest.records) == {"exp:pwn:demo-rop", "knowledge:demo"}

    db = lancedb.connect(str(index_dir))
    table = db.open_table("chunks")
    assert table.count_rows() == 7
    rows = table.to_arrow().to_pylist()
    assert {row["chunk_id"] for row in rows} == {
        chunk_id for record in manifest.records.values() for chunk_id in record.chunk_ids
    }
    assert all(len(row["vector"]) == 8 for row in rows)
    assert all(row["content_hash"] for row in rows)


def test_build_can_skip_fts(tmp_path: Path) -> None:
    exp_dir, knowledge_dir = _write_corpus(tmp_path)
    index_dir = tmp_path / "lancedb"
    manifest_path = tmp_path / "index_manifest.json"

    result = build_index(
        exp_dir=exp_dir,
        knowledge_dir=knowledge_dir,
        index_dir=index_dir,
        manifest_path=manifest_path,
        provider=StubEmbeddingProvider(dim=8),
        created_at="2026-12-04T00:00:00+00:00",
        create_fts=False,
    )

    assert result.record_count == 2
    assert load_manifest(manifest_path).fts is None


def test_build_is_deterministic_for_same_input(tmp_path: Path) -> None:
    exp_dir, knowledge_dir = _write_corpus(tmp_path)
    provider = StubEmbeddingProvider(dim=8)
    kwargs = dict(
        exp_dir=exp_dir,
        knowledge_dir=knowledge_dir,
        index_dir=tmp_path / "lancedb",
        manifest_path=tmp_path / "index_manifest.json",
        provider=provider,
        created_at="2026-12-04T00:00:00+00:00",
    )

    first = build_index(**kwargs)
    second = build_index(**kwargs)

    assert first.index_hash == second.index_hash
    assert first.chunk_count == second.chunk_count
