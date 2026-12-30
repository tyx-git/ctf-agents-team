"""按 record/chunk hash 增量更新索引。

``check_index`` 只计算差异并报告，不加载模型、不读向量列、不写盘；
``update_index`` 复用同一份分析结果，只重嵌入新增/变化的 chunk，先写到
staging，验收通过后再切换索引目录和 manifest。两者共用 ``_analyze_update``，
避免两套 diff 逻辑走偏——区别只在于是否传入 provider。
"""

from __future__ import annotations

import argparse
import gc
import json
import os
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from chunking import chunk_records, embed_text
from contracts import Chunk
from embeddings.base import EmbeddingProvider
from embeddings.bge_m3 import BgeM3EmbeddingProvider
from log import configure_logging, get_logger, log_operation
from sources.exp import load_exp_records
from sources.knowledge import load_knowledge_docs
from stores.lance import LanceChunkStore

from indexing.build import _validate_vectors
from indexing.manifest import (
    EmbeddingInfo,
    FtsInfo,
    IndexManifest,
    build_manifest,
    load_manifest,
    write_manifest,
)
from indexing.schema import CHUNK_COLUMNS, chunk_metadata, chunk_schema, chunk_to_row

logger = get_logger(__name__)


class IndexStateError(ValueError):
    """索引在磁盘上的实际状态不足以做增量更新。

    ``code`` 供 API 层直接映射成对外错误码：``index_missing`` 表示索引/表
    不存在，``index_mismatch`` 表示索引与 manifest 对不上（需要 build）。
    语料本身的问题（YAML/JSONL 结构错误）仍是普通 ``ValueError``。
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class UpdateResult:
    """一次增量更新的可打印结果。"""

    table: str
    record_count: int
    chunk_count: int
    added_records: int
    updated_records: int
    deleted_records: int
    unchanged_records: int
    added_chunks: int
    updated_chunks: int
    deleted_chunks: int
    unchanged_chunks: int
    embedded_chunks: int
    reused_chunks: int
    changed: bool
    promoted: bool
    index_hash: str
    index_dir: str
    manifest_path: str
    staging_dir: str | None
    staged_manifest_path: str | None
    backup_index_dir: str | None
    backup_manifest_path: str | None
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class UpdateCheck:
    """一次增量检查（不写盘）的可打印结果；路径由调用方已知，不进结果。"""

    table: str
    record_count: int
    chunk_count: int
    added_records: int
    updated_records: int
    deleted_records: int
    unchanged_records: int
    added_chunks: int
    updated_chunks: int
    deleted_chunks: int
    unchanged_chunks: int
    pending_embed_chunks: int
    reused_chunks: int
    changed: bool
    index_hash: str
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class _ManifestEmbedding:
    """从 manifest 还原的 embedding 描述。

    ``check`` 不加载模型，但生成预览 manifest 需要 ``name/model/dim/
    normalize/fingerprint()`` 这几项；旧索引的 embedding 信息已经完整记录在
    manifest 里，直接复用即可，不必去读模型文件。
    """

    name: str
    model: str
    dim: int
    normalize: bool
    fingerprint_value: str

    def fingerprint(self) -> str:
        return self.fingerprint_value


def _manifest_embedding(info: EmbeddingInfo) -> _ManifestEmbedding:
    return _ManifestEmbedding(
        name=info.provider,
        model=info.model,
        dim=info.dim,
        normalize=info.normalize,
        fingerprint_value=info.fingerprint,
    )


@dataclass(frozen=True)
class _UpdatePlan:
    """解析、切块与 diff 的中间结果；check 与 update 共用。"""

    table: str
    records: list[Any]
    chunks: list[Chunk]
    manifest: IndexManifest
    reused_vectors: dict[str, list[float]]
    reused_chunk_ids: set[str]
    texts_to_embed: list[str]
    chunks_to_embed: list[Chunk]
    added_records: set[str]
    updated_records: set[str]
    deleted_records: set[str]
    unchanged_records: set[str]
    added_chunk_ids: set[str]
    updated_chunk_ids: set[str]
    deleted_chunk_ids: set[str]
    unchanged_chunk_ids: set[str]
    metadata_changed: bool
    fts_present: bool
    warnings: tuple[str, ...]

    @property
    def changed(self) -> bool:
        """任何记录/chunk 差异、元数据变化或 FTS 缺失都需要重写索引。"""

        return bool(
            self.added_records
            or self.updated_records
            or self.deleted_records
            or self.added_chunk_ids
            or self.updated_chunk_ids
            or self.deleted_chunk_ids
            or self.metadata_changed
            or not self.fts_present
        )


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _record_hashes(chunks: Sequence[Chunk]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for chunk in chunks:
        previous = hashes.setdefault(chunk.record_id, chunk.record_hash)
        if previous != chunk.record_hash:
            raise ValueError(f"record {chunk.record_id} 的 record_hash 不一致")
    return hashes


def _changed_metadata(chunk: Chunk, old_row: dict[str, Any]) -> bool:
    """旧行的非向量列是否与当前 chunk 不一致（用于判断是否需要重写行）。"""

    expected = chunk_metadata(chunk)
    for key, value in expected.items():
        if old_row.get(key) != value:
            return True
    return False


def _staging_path(
    index_dir: Path,
    staging_dir: str | Path | None,
    timestamp: str,
) -> Path:
    if staging_dir is None:
        return index_dir.parent / f"{index_dir.name}.update-{timestamp}"
    return Path(staging_dir)


def _validate_staging_path(staging: Path, index_dir: Path) -> None:
    resolved_staging = staging.resolve()
    resolved_index = index_dir.resolve()
    if resolved_staging == resolved_index:
        raise ValueError("staging 目录不能等于索引目录")
    if resolved_index in resolved_staging.parents:
        raise ValueError("staging 目录不能放在索引目录内部")
    if staging.exists():
        if not staging.is_dir():
            raise ValueError(f"staging 路径不是目录: {staging}")
        if any(staging.iterdir()):
            raise ValueError(f"staging 目录非空: {staging}")


def _analyze_update(
    *,
    exp_dir: str | Path,
    knowledge_dir: str | Path,
    index_dir: str | Path,
    manifest_path: str | Path,
    provider: EmbeddingProvider | None = None,
    table_name: str | None = None,
) -> _UpdatePlan:
    """读取现状与最新语料，算出记录/chunk 级 diff 与待嵌入清单。

    只做校验和分类，不嵌入、不写盘。``provider`` 为 ``None`` 时走纯只读检查：
    不加载模型、不读向量列、不比较 embedding 指纹，维度以 manifest 记录为准。
    传入 ``provider`` 时额外校验维度与 fingerprint，维度/fingerprint/表计数
    不一致时抛 ``ValueError``，提示需要全量重建。
    """

    index_dir = Path(index_dir)
    manifest_path = Path(manifest_path)
    manifest = load_manifest(manifest_path)
    if table_name is None:
        table_name = manifest.table
    elif table_name != manifest.table:
        raise IndexStateError(
            "index_mismatch",
            f"manifest 表名 {manifest.table!r} 与请求的 {table_name!r} 不一致",
        )

    # 维度以 manifest 为准：check 不加载模型，旧索引记录的维度就是唯一事实来源。
    dim = manifest.embedding.dim
    if provider is not None:
        if dim != provider.dim:
            raise IndexStateError(
                "index_mismatch",
                f"manifest 向量维度 {dim} 与 provider.dim {provider.dim} 不一致；"
                "请全量重建",
            )
        fingerprint = provider.fingerprint()
        if manifest.embedding.fingerprint != fingerprint:
            raise IndexStateError(
                "index_mismatch", "embedding fingerprint 不一致；请全量重建"
            )

    if not index_dir.is_dir():
        raise IndexStateError("index_missing", f"索引目录不存在: {index_dir}")

    store = LanceChunkStore(index_dir)
    try:
        if not store.table_exists(table_name):
            raise IndexStateError(
                "index_missing", f"索引表不存在: {index_dir / table_name}"
            )
        row_count = store.count_rows(table_name)
        expected_rows = int(manifest.counts.get("chunk_count", -1))
        if row_count != expected_rows:
            raise IndexStateError(
                "index_mismatch",
                f"manifest chunk_count {expected_rows} 与表行数 {row_count} 不一致",
            )
        existing_dim = store.vector_dim(table_name)
        if existing_dim != dim:
            raise IndexStateError(
                "index_mismatch",
                f"表 vector 维度 {existing_dim} 与 manifest 维度 {dim} 不一致",
            )

        # 纯只读检查不需要向量：跳过 1024 维大列，既省内存也更快。
        columns = CHUNK_COLUMNS if provider is not None else (
            tuple(name for name in CHUNK_COLUMNS if name != "vector")
        )
        old_rows = store.read_rows(table_name, columns=columns)
        old_names = manifest.fts.index_name if manifest.fts is not None else "fts_content"
        fts_present = (
            manifest.fts is not None
            and store.has_fts_index(table_name, name=old_names)
        )
    finally:
        store.close()
    gc.collect()

    old_by_id: dict[str, dict[str, Any]] = {}
    for row in old_rows:
        chunk_id = row.get("chunk_id")
        if not isinstance(chunk_id, str) or not chunk_id:
            raise ValueError("旧表存在空 chunk_id")
        if chunk_id in old_by_id:
            raise ValueError(f"旧表 chunk_id 重复: {chunk_id}")
        old_by_id[chunk_id] = row

    exp_records, exp_warnings = load_exp_records(Path(exp_dir))
    knowledge_docs, knowledge_warnings = load_knowledge_docs(Path(knowledge_dir))
    records = [*exp_records, *knowledge_docs]
    if not records:
        raise ValueError("exp 与 knowledge 都没有可索引记录")

    chunks = chunk_records(records)
    if not chunks:
        raise ValueError("切块结果为空")
    chunk_ids = [chunk.chunk_id for chunk in chunks]
    if len(set(chunk_ids)) != len(chunk_ids):
        duplicates = sorted({chunk_id for chunk_id in chunk_ids if chunk_ids.count(chunk_id) > 1})
        raise ValueError(f"chunk_id 重复: {duplicates[:5]}")

    current_record_hashes = _record_hashes(chunks)

    old_record_ids = set(manifest.records)
    current_record_ids = set(current_record_hashes)
    added_records = current_record_ids - old_record_ids
    deleted_records = old_record_ids - current_record_ids
    common_records = current_record_ids & old_record_ids
    updated_records = {
        record_id
        for record_id in common_records
        if manifest.records[record_id].record_hash != current_record_hashes[record_id]
    }
    unchanged_records = common_records - updated_records

    old_chunk_ids = set(old_by_id)
    current_chunk_ids = set(chunk_ids)
    added_chunk_ids = current_chunk_ids - old_chunk_ids
    deleted_chunk_ids = old_chunk_ids - current_chunk_ids
    common_chunks = current_chunk_ids & old_chunk_ids

    chunk_by_id = {chunk.chunk_id: chunk for chunk in chunks}
    updated_chunk_ids = {
        chunk_id
        for chunk_id in common_chunks
        if old_by_id[chunk_id].get("chunk_hash") != chunk_by_id[chunk_id].chunk_hash
    }
    unchanged_chunk_ids = common_chunks - updated_chunk_ids

    # check 不读向量列：命中 hash 就只计为可复用，元数据比对照常进行。
    reused_vectors: dict[str, list[float]] = {}
    reused_chunk_ids: set[str] = set()
    texts_to_embed: list[str] = []
    chunks_to_embed: list[Chunk] = []
    metadata_changed = False

    for chunk in chunks:
        row = old_by_id.get(chunk.chunk_id)
        if row is not None and row.get("chunk_hash") == chunk.chunk_hash:
            reused_chunk_ids.add(chunk.chunk_id)
            if provider is not None:
                vector = [float(value) for value in row.get("vector", [])]
                if len(vector) != dim:
                    raise ValueError(
                        f"旧 chunk {chunk.chunk_id} 向量维度 {len(vector)}，期望 {dim}"
                    )
                reused_vectors[chunk.chunk_id] = vector
            if _changed_metadata(chunk, row):
                metadata_changed = True
        else:
            texts_to_embed.append(embed_text(chunk))
            chunks_to_embed.append(chunk)

    return _UpdatePlan(
        table=table_name,
        records=records,
        chunks=chunks,
        manifest=manifest,
        reused_vectors=reused_vectors,
        reused_chunk_ids=reused_chunk_ids,
        texts_to_embed=texts_to_embed,
        chunks_to_embed=chunks_to_embed,
        added_records=added_records,
        updated_records=updated_records,
        deleted_records=deleted_records,
        unchanged_records=unchanged_records,
        added_chunk_ids=added_chunk_ids,
        updated_chunk_ids=updated_chunk_ids,
        deleted_chunk_ids=deleted_chunk_ids,
        unchanged_chunk_ids=unchanged_chunk_ids,
        metadata_changed=metadata_changed,
        fts_present=fts_present,
        warnings=tuple(exp_warnings + knowledge_warnings),
    )


@log_operation("index.check")
def check_index(
    *,
    exp_dir: str | Path,
    knowledge_dir: str | Path,
    index_dir: str | Path,
    manifest_path: str | Path,
    table_name: str | None = None,
) -> UpdateCheck:
    """只报告增量差异：不加载模型、不嵌入、不写盘、不切换索引。

    维度与 embedding 指纹以 manifest 记录为准，因此本函数在模型未下载的机器上
    也能运行；模型变更需要在 ``update`` / ``build`` 阶段发现。
    """

    plan = _analyze_update(
        exp_dir=exp_dir,
        knowledge_dir=knowledge_dir,
        index_dir=index_dir,
        manifest_path=manifest_path,
        provider=None,
        table_name=table_name,
    )

    index_hash = plan.manifest.index_hash
    if plan.changed:
        # 预览 manifest 的 index_hash 与真正 update 后的值一致，便于比对。
        preview = build_manifest(
            plan.chunks,
            provider=_manifest_embedding(plan.manifest.embedding),
            table=plan.table,
        )
        index_hash = preview.index_hash

    logger.info(
        "event=index.check records=%d chunks=%d changed=%s pending_embed=%d reused=%d",
        len(plan.records),
        len(plan.chunks),
        plan.changed,
        len(plan.texts_to_embed),
        len(plan.reused_chunk_ids),
    )
    return UpdateCheck(
        table=plan.table,
        record_count=len(plan.records),
        chunk_count=len(plan.chunks),
        added_records=len(plan.added_records),
        updated_records=len(plan.updated_records),
        deleted_records=len(plan.deleted_records),
        unchanged_records=len(plan.unchanged_records),
        added_chunks=len(plan.added_chunk_ids),
        updated_chunks=len(plan.updated_chunk_ids),
        deleted_chunks=len(plan.deleted_chunk_ids),
        unchanged_chunks=len(plan.unchanged_chunk_ids),
        pending_embed_chunks=len(plan.texts_to_embed),
        reused_chunks=len(plan.reused_chunk_ids),
        changed=plan.changed,
        index_hash=index_hash,
        warnings=plan.warnings,
    )


@log_operation("index.update")
def update_index(
    *,
    exp_dir: str | Path,
    knowledge_dir: str | Path,
    index_dir: str | Path,
    manifest_path: str | Path,
    provider: EmbeddingProvider,
    table_name: str | None = None,
    batch_size: int = 32,
    created_at: str | None = None,
    promote: bool = True,
    staging_dir: str | Path | None = None,
) -> UpdateResult:
    """增量更新已有索引；只重嵌新增/变化的 chunk，写盘后提升为正式索引。"""

    plan = _analyze_update(
        exp_dir=exp_dir,
        knowledge_dir=knowledge_dir,
        index_dir=index_dir,
        manifest_path=manifest_path,
        provider=provider,
        table_name=table_name,
    )
    index_dir = Path(index_dir)
    manifest_path = Path(manifest_path)
    manifest = plan.manifest

    result_counts = dict(
        table=plan.table,
        record_count=len(plan.records),
        chunk_count=len(plan.chunks),
        added_records=len(plan.added_records),
        updated_records=len(plan.updated_records),
        deleted_records=len(plan.deleted_records),
        unchanged_records=len(plan.unchanged_records),
        added_chunks=len(plan.added_chunk_ids),
        updated_chunks=len(plan.updated_chunk_ids),
        deleted_chunks=len(plan.deleted_chunk_ids),
        unchanged_chunks=len(plan.unchanged_chunk_ids),
        embedded_chunks=len(plan.texts_to_embed),
        reused_chunks=len(plan.reused_chunk_ids),
        changed=plan.changed,
        promoted=False,
        index_hash=manifest.index_hash,
        index_dir=str(index_dir),
        manifest_path=str(manifest_path),
        staging_dir=None,
        staged_manifest_path=None,
        backup_index_dir=None,
        backup_manifest_path=None,
        warnings=plan.warnings,
    )

    if not plan.changed:
        logger.info(
            "event=index.update.no_changes records=%d chunks=%d",
            len(plan.records),
            len(plan.chunks),
        )
        return UpdateResult(**result_counts)

    new_vectors: dict[str, list[float]] = {}
    if plan.texts_to_embed:
        started = perf_counter()
        vectors = provider.encode(plan.texts_to_embed, batch_size=batch_size)
        _validate_vectors(
            vectors,
            expected_count=len(plan.texts_to_embed),
            dim=provider.dim,
        )
        new_vectors = {
            chunk.chunk_id: [float(value) for value in vector]
            for chunk, vector in zip(plan.chunks_to_embed, vectors)
        }
        logger.info(
            "event=index.update.embedding.completed chunks=%d duration_ms=%.1f",
            len(plan.texts_to_embed),
            (perf_counter() - started) * 1000,
        )

    rows: list[dict[str, Any]] = []
    for chunk in plan.chunks:
        vector = plan.reused_vectors.get(chunk.chunk_id) or new_vectors.get(chunk.chunk_id)
        if vector is None:
            raise RuntimeError(f"chunk {chunk.chunk_id} 没有可用向量")
        rows.append(chunk_to_row(chunk, vector))

    timestamp = _timestamp()
    staging = _staging_path(index_dir, staging_dir, timestamp)
    _validate_staging_path(staging, index_dir)
    staging.mkdir(parents=True, exist_ok=True)

    staging_store = LanceChunkStore(staging)
    try:
        started = perf_counter()
        staging_store.write_table(plan.table, rows, chunk_schema(provider.dim))
        written = staging_store.count_rows(plan.table)
        if written != len(rows):
            raise RuntimeError(f"staging 写入 {written} 行，期望 {len(rows)} 行")

        fts_field = manifest.fts.field if manifest.fts is not None else "content"
        fts_name = manifest.fts.index_name if manifest.fts is not None else "fts_content"
        fts_tokenizer = manifest.fts.tokenizer if manifest.fts is not None else "icu"
        fts_language = manifest.fts.language if manifest.fts is not None else "English"
        staging_store.create_fts_index(
            plan.table,
            fts_field,
            name=fts_name,
            tokenizer=fts_tokenizer,
            language=fts_language,
        )
        if not staging_store.has_fts_index(plan.table, name=fts_name):
            raise RuntimeError(f"staging 上找不到 FTS 索引 {fts_name}")
        fts = FtsInfo(
            field=fts_field,
            index_name=fts_name,
            tokenizer=fts_tokenizer,
            language=fts_language,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        logger.info(
            "event=index.update.staging_written rows=%d duration_ms=%.1f",
            written,
            (perf_counter() - started) * 1000,
        )
    finally:
        staging_store.close()

    new_manifest = build_manifest(
        plan.chunks,
        provider=provider,
        table=plan.table,
        created_at=created_at,
        fts=fts,
    )
    staged_manifest_path = manifest_path.with_name(
        f"{manifest_path.name}.next-{timestamp}"
    )
    write_manifest(staged_manifest_path, new_manifest)

    result_counts.update(
        index_hash=new_manifest.index_hash,
        staging_dir=str(staging),
        staged_manifest_path=str(staged_manifest_path),
    )

    if not promote:
        logger.info(
            "event=index.update.staged records=%d chunks=%d staging=%s manifest=%s",
            len(plan.records),
            len(plan.chunks),
            staging,
            staged_manifest_path,
        )
        return UpdateResult(**result_counts)

    backup_index = Path(f"{index_dir}.prev-{timestamp}")
    backup_manifest = Path(f"{manifest_path}.prev-{timestamp}")
    if backup_index.exists():
        raise ValueError(f"备份索引目录已存在: {backup_index}")
    if backup_manifest.exists():
        raise ValueError(f"备份 manifest 已存在: {backup_manifest}")

    gc.collect()
    os.replace(index_dir, backup_index)
    try:
        os.replace(staging, index_dir)
    except Exception:
        # 尽量把旧索引放回去，避免失败后没有可用索引。
        os.replace(backup_index, index_dir)
        raise

    try:
        os.replace(manifest_path, backup_manifest)
        os.replace(staged_manifest_path, manifest_path)
    except Exception:
        # 索引已经切换；manifest 失败时保留旧 manifest 备份与新索引，提示人工处理。
        logger.error(
            "event=index.update.promote_manifest_failed index=%s backup_manifest=%s staged_manifest=%s",
            index_dir,
            backup_manifest,
            staged_manifest_path,
        )
        raise

    result_counts.update(
        promoted=True,
        backup_index_dir=str(backup_index),
        backup_manifest_path=str(backup_manifest),
        staging_dir=None,
        staged_manifest_path=None,
    )
    logger.info(
        "event=index.update.promoted records=%d chunks=%d embedded=%d reused=%d backup=%s",
        len(plan.records),
        len(plan.chunks),
        len(plan.texts_to_embed),
        len(plan.reused_chunk_ids),
        backup_index,
    )
    return UpdateResult(**result_counts)


def main(argv: Sequence[str] | None = None) -> int:
    """命令行入口；默认使用 ``rag/bge-m3`` 的 ONNX 模型。"""

    repo_root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description="Incrementally update the CTF RAG index")
    parser.add_argument("--exp", default=str(repo_root / "exp"), help="exp 目录")
    parser.add_argument(
        "--knowledge",
        default=str(repo_root / "knowledge"),
        help="knowledge 目录",
    )
    parser.add_argument(
        "--index-dir",
        default=str(repo_root / "rag" / "data" / "lancedb"),
        help="LanceDB 目录",
    )
    parser.add_argument(
        "--manifest",
        default=str(repo_root / "rag" / "data" / "index_manifest.json"),
        help="manifest 路径",
    )
    parser.add_argument(
        "--model",
        default=str(repo_root / "rag" / "bge-m3"),
        help="bge-m3 模型目录",
    )
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--staging-dir", default=None)
    parser.add_argument("--no-promote", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    configure_logging()
    provider = BgeM3EmbeddingProvider(
        args.model,
        max_length=args.max_length,
        threads=args.threads,
    )
    result = update_index(
        exp_dir=args.exp,
        knowledge_dir=args.knowledge,
        index_dir=args.index_dir,
        manifest_path=args.manifest,
        provider=provider,
        batch_size=args.batch_size,
        promote=not args.no_promote,
        staging_dir=args.staging_dir,
    )
    if args.json:
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    else:
        print(
            f"update {result.record_count} records / {result.chunk_count} chunks "
            f"embedded={result.embedded_chunks} reused={result.reused_chunks} "
            f"changed={result.changed} promoted={result.promoted} -> {result.index_dir}"
        )
        if result.staging_dir:
            print(f"staging: {result.staging_dir}")
        if result.staged_manifest_path:
            print(f"staged manifest: {result.staged_manifest_path}")
        if result.backup_index_dir:
            print(f"backup: {result.backup_index_dir}")
        if result.warnings:
            print(f"warnings: {len(result.warnings)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
