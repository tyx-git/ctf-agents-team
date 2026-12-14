"""增量 update：只重嵌新增/变化 chunk，并正确切换索引。"""

from __future__ import annotations

from pathlib import Path

import lancedb
import pytest

from indexing.manifest import load_manifest
from indexing.update import IndexStateError, check_index, update_index
from retrieval.fts import FtsRetriever
from stores.lance import LanceChunkStore
from support import StubEmbeddingProvider, build_tiny_index


class TrackingStubProvider(StubEmbeddingProvider):
    """记录 encode 收到的文本，用于断言没有重复嵌入。"""

    def __init__(self, dim: int = 8) -> None:
        super().__init__(dim=dim)
        self.texts: list[str] = []

    def encode(self, texts, *, batch_size: int = 32):
        self.texts.extend(texts)
        return super().encode(texts, batch_size=batch_size)


def _exp_path(root: Path) -> Path:
    return root / "exp" / "pwn" / "pwn.jsonl"


def _read_rows(index_dir: Path) -> dict[str, dict]:
    store = LanceChunkStore(index_dir)
    try:
        return {row["chunk_id"]: row for row in store.read_rows("chunks")}
    finally:
        store.close()


def _update(root: Path, provider, **kwargs):
    return update_index(
        exp_dir=root / "exp",
        knowledge_dir=root / "knowledge",
        index_dir=root / "data" / "lancedb",
        manifest_path=root / "data" / "index_manifest.json",
        provider=provider,
        batch_size=8,
        created_at="2026-12-06T00:00:00+00:00",
        **kwargs,
    )


def _check(root: Path, **kwargs):
    return check_index(
        exp_dir=root / "exp",
        knowledge_dir=root / "knowledge",
        index_dir=root / "data" / "lancedb",
        manifest_path=root / "data" / "index_manifest.json",
        **kwargs,
    )


def test_update_reuses_unchanged_vectors(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    old_manifest = load_manifest(manifest_path)
    old_rows = _read_rows(index_dir)

    exp = _exp_path(tmp_path)
    exp.write_text(
        exp.read_text(encoding="utf-8").replace(
            "ret2libc 先泄露 libc 地址。",
            "ret2libc 先泄露 libc 基址。",
        ),
        encoding="utf-8",
    )

    provider = TrackingStubProvider(dim=8)
    result = _update(tmp_path, provider)

    assert result.changed is True
    assert result.promoted is True
    assert result.embedded_chunks == 1
    assert result.reused_chunks == len(old_rows) - 1
    assert len(provider.texts) == 1
    assert "基址" in provider.texts[0]

    new_rows = _read_rows(index_dir)
    assert set(new_rows) == set(old_rows)
    changed = [
        chunk_id
        for chunk_id in old_rows
        if old_rows[chunk_id]["vector"] != new_rows[chunk_id]["vector"]
    ]
    assert changed == ["exp:pwn:demo-rop:access-0"]
    assert load_manifest(manifest_path).index_hash != old_manifest.index_hash


def test_update_adds_and_deletes_records_and_keeps_fts(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    exp = _exp_path(tmp_path)
    exp.write_text(
        exp.read_text(encoding="utf-8")
        + '{"challenge":"Pwn","name":"Second ROP",'
        '"technique":"ret2libc",'
        '"status":"solved",'
        '"experience":["先泄露 libc。","再布置 ROP。","最后 getshell。"],'
        '"artifacts":{"offset":32}}\n',
        encoding="utf-8",
    )
    (tmp_path / "knowledge" / "demo.md").unlink()

    provider = TrackingStubProvider(dim=8)
    result = _update(tmp_path, provider)

    assert result.added_records == 1
    assert result.deleted_records == 1
    assert result.added_chunks == 4  # 1 record + 3 access
    assert result.deleted_chunks == 1  # knowledge section
    assert result.changed is True

    manifest = load_manifest(manifest_path)
    assert set(manifest.records) == {"exp:pwn:demo-rop", "exp:pwn:second-rop"}
    assert manifest.counts["chunk_count"] == 8
    rows = _read_rows(index_dir)
    assert len(rows) == 8
    assert all(not chunk_id.startswith("knowledge:") for chunk_id in rows)

    retriever = FtsRetriever(index_dir, manifest_path)
    hits = retriever.search("ret2libc", limit=5)
    assert hits


def test_update_line_shift_reuses_vector_but_refreshes_source_line(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    old_rows = _read_rows(index_dir)
    exp = _exp_path(tmp_path)
    exp.write_text("\n" + exp.read_text(encoding="utf-8"), encoding="utf-8")

    provider = TrackingStubProvider(dim=8)
    result = _update(tmp_path, provider)

    assert result.changed is True
    assert result.embedded_chunks == 0
    assert provider.texts == []
    new_rows = _read_rows(index_dir)
    assert set(new_rows) == set(old_rows)
    for chunk_id, old in old_rows.items():
        assert new_rows[chunk_id]["vector"] == old["vector"]
    assert new_rows["exp:pwn:demo-rop"]["source_line"] == 2
    assert new_rows["exp:pwn:demo-rop:access-0"]["source_line"] == 2


def test_check_does_not_encode_or_write(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    old_manifest = load_manifest(manifest_path)
    exp = _exp_path(tmp_path)
    exp.write_text(
        exp.read_text(encoding="utf-8").replace("格式化字符串可以覆写 GOT。", "格式化字符串可以改 GOT。"),
        encoding="utf-8",
    )

    result = _check(tmp_path)

    assert result.changed is True
    assert result.pending_embed_chunks == 1
    assert result.reused_chunks == old_manifest.counts["chunk_count"] - 1
    assert result.index_hash != old_manifest.index_hash
    assert load_manifest(manifest_path).index_hash == old_manifest.index_hash
    assert len(_read_rows(index_dir)) == old_manifest.counts["chunk_count"]


def test_check_no_changes_is_noop(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    old_manifest = load_manifest(manifest_path)

    result = _check(tmp_path)

    assert result.changed is False
    assert result.pending_embed_chunks == 0
    assert result.reused_chunks == old_manifest.counts["chunk_count"]
    assert result.index_hash == old_manifest.index_hash
    assert len(_read_rows(index_dir)) == old_manifest.counts["chunk_count"]


def test_check_signature_has_no_provider(tmp_path: Path) -> None:
    """check 与模型解耦：签名里就不该出现 provider，也不该读向量列。"""

    import inspect

    parameters = inspect.signature(check_index).parameters
    assert "provider" not in parameters
    assert "created_at" not in parameters

    build_tiny_index(tmp_path)
    result = _check(tmp_path)
    assert result.reused_chunks == result.unchanged_chunks


def test_check_flags_missing_index_without_creating_it(tmp_path: Path) -> None:
    """索引目录不存在时应直接报错，不能在只读检查里凭空建目录。"""

    _, manifest_path, _ = build_tiny_index(tmp_path)
    (tmp_path / "ghost").mkdir()
    ghost_index = tmp_path / "ghost" / "data" / "lancedb"

    with pytest.raises(IndexStateError, match="索引目录不存在") as excinfo:
        check_index(
            exp_dir=tmp_path / "exp",
            knowledge_dir=tmp_path / "knowledge",
            index_dir=ghost_index,
            manifest_path=manifest_path,
        )
    assert excinfo.value.code == "index_missing"
    assert not ghost_index.exists()


def test_update_reports_missing_index_as_index_missing(tmp_path: Path) -> None:
    """索引目录/表缺失属于 index_missing，不该被当成 update_failed。"""

    _, manifest_path, _ = build_tiny_index(tmp_path)
    (tmp_path / "ghost").mkdir()
    ghost_index = tmp_path / "ghost" / "data" / "lancedb"

    with pytest.raises(IndexStateError) as excinfo:
        update_index(
            exp_dir=tmp_path / "exp",
            knowledge_dir=tmp_path / "knowledge",
            index_dir=ghost_index,
            manifest_path=manifest_path,
            provider=TrackingStubProvider(dim=8),
        )
    assert excinfo.value.code == "index_missing"
    assert not ghost_index.exists()


def test_check_preview_hash_matches_update_result(tmp_path: Path) -> None:
    """check 给出的 index_hash 必须等于随后 update 落盘的 manifest。"""

    _, manifest_path, provider = build_tiny_index(tmp_path)
    exp = _exp_path(tmp_path)
    exp.write_text(
        exp.read_text(encoding="utf-8").replace("先泄露 libc 地址", "先泄露 libc 基址"),
        encoding="utf-8",
    )

    preview = _check(tmp_path)
    assert preview.changed is True

    _update(tmp_path, provider)
    assert load_manifest(manifest_path).index_hash == preview.index_hash


def test_update_no_changes_is_noop(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    old_manifest = load_manifest(manifest_path)
    provider = TrackingStubProvider(dim=8)

    result = _update(tmp_path, provider)

    assert result.changed is False
    assert result.embedded_chunks == 0
    assert result.staging_dir is None
    assert result.promoted is False
    assert provider.texts == []
    assert load_manifest(manifest_path).index_hash == old_manifest.index_hash
    assert len(_read_rows(index_dir)) == old_manifest.counts["chunk_count"]


def test_update_rejects_provider_mismatch(tmp_path: Path) -> None:
    build_tiny_index(tmp_path)

    with pytest.raises(IndexStateError, match="向量维度|fingerprint") as excinfo:
        _update(tmp_path, StubEmbeddingProvider(dim=16))
    assert excinfo.value.code == "index_mismatch"


def test_update_rejects_table_count_mismatch(tmp_path: Path) -> None:
    index_dir, _ = build_tiny_index(tmp_path)[:2]
    db = lancedb.connect(str(index_dir))
    table = db.open_table("chunks")
    table.delete("chunk_id = 'exp:pwn:demo-rop:access-0'")
    db.close()

    with pytest.raises(IndexStateError, match="chunk_count") as excinfo:
        _update(tmp_path, StubEmbeddingProvider(dim=8))
    assert excinfo.value.code == "index_mismatch"


def test_update_promotes_and_keeps_backup(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    exp = _exp_path(tmp_path)
    exp.write_text(
        exp.read_text(encoding="utf-8").replace("直接覆盖返回地址", "直接覆盖保存的返回地址"),
        encoding="utf-8",
    )

    result = _update(tmp_path, TrackingStubProvider(dim=8))

    assert result.promoted is True
    assert result.backup_index_dir is not None
    assert result.backup_manifest_path is not None
    assert Path(result.backup_index_dir).is_dir()
    assert Path(result.backup_manifest_path).is_file()
    assert (index_dir / "chunks.lance").exists()
    assert load_manifest(manifest_path).counts["chunk_count"] == result.chunk_count


def test_update_without_promote_leaves_staging_for_inspection(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path)
    old_hash = load_manifest(manifest_path).index_hash
    exp = _exp_path(tmp_path)
    exp.write_text(
        exp.read_text(encoding="utf-8").replace("直接覆盖返回地址", "直接覆盖保存的返回地址"),
        encoding="utf-8",
    )

    provider = TrackingStubProvider(dim=8)
    result = _update(tmp_path, provider, promote=False)

    assert result.changed is True
    assert result.promoted is False
    assert result.staging_dir is not None
    assert Path(result.staging_dir).is_dir()
    assert result.staged_manifest_path is not None
    assert Path(result.staged_manifest_path).is_file()
    assert load_manifest(manifest_path).index_hash == old_hash
    assert result.backup_index_dir is None
    assert result.backup_manifest_path is None

