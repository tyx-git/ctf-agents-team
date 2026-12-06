"""已有表补建 FTS 索引的测试。"""

from __future__ import annotations

from pathlib import Path

from indexing.fts import add_fts_index
from indexing.manifest import load_manifest
from retrieval.fts import FtsRetriever
from support import build_tiny_index


def test_add_fts_index_to_existing_table(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path, create_fts=False)
    assert load_manifest(manifest_path).fts is None

    result = add_fts_index(index_dir=index_dir, manifest_path=manifest_path)

    manifest = load_manifest(manifest_path)
    assert manifest.fts is not None
    assert manifest.fts.index_name == result.index_name == "fts_content"
    assert manifest.fts.tokenizer == "icu"
    assert FtsRetriever(index_dir, manifest_path).search("格式化字符串", limit=5)
