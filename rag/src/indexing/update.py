"""按 record/chunk hash 增量更新索引。

未变的 chunk 直接复用旧向量，只对新增或内容变化的 chunk 重新 embedding；
新表先写到 staging，验收通过后再切换索引目录和 manifest。
"""

from __future__ import annotations

import argparse
import gc
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any, Sequence

from chunking import chunk_records, embed_text
from contracts import Chunk
from embeddings.bge_m3 import BgeM3EmbeddingProvider
from embeddings.base import EmbeddingProvider
from indexing.build import _validate_vectors
from indexing.manifest import (
    FtsInfo,
    build_manifest,
    load_manifest,
    write_manifest,
)
from indexing.schema import chunk_schema, chunk_to_row
from log import configure_logging, get_logger, log_operation
from sources.exp import load_exp_records
from sources.knowledge import load_knowledge_docs
from stores.lance import LanceChunkStore

logger = get_logger(__name__)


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


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _record_hashes(chunks: Sequence[Chunk]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for chunk in chunks:
        previous = hashes.setdefault(chunk.record_id, chunk.record_hash)
        if previous != chunk.record_hash:
            raise ValueError(f"record {chunk.record_id} 的 record_hash 不一致")
    return hashes


def _changed_metadata(
    chunk: Chunk,
    old_row: dict[str, Any],
    vector: Sequence[float],
) -> bool:
    expected = chunk_to_row(chunk, vector)
    for key, value in expected.items():
        if key == "vector":
            continue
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
    dry_run: bool = False,
    promote: bool = True,
    staging_dir: str | Path | None = None,
) -> UpdateResult:
    """增量更新已有索引；只重嵌新增/变化的 chunk。"""

    index_dir = Path(index_dir)
    manifest_path = Path(manifest_path)
    manifest = load_manifest(manifest_path)
    if table_name is None:
        table_name = manifest.table
    elif table_name != manifest.table:
        raise ValueError(
            f"manifest 表名 {manifest.table!r} 与请求的 {table_name!r} 不一致"
        )

    if manifest.embedding.dim != provider.dim:
        raise ValueError(
            f"manifest 向量维度 {manifest.embedding.dim} 与 provider.dim {provider.dim} 不一致；"
            "请全量重建"
        )
    fingerprint = provider.fingerprint()
    if manifest.embedding.fingerprint != fingerprint:
        raise ValueError("embedding fingerprint 不一致；请全量重建")

    store = LanceChunkStore(index_dir)
    if not store.table_exists(table_name):
        raise ValueError(f"索引表不存在: {index_dir / table_name}")
    row_count = store.count_rows(table_name)
    expected_rows = int(manifest.counts.get("chunk_count", -1))
    if row_count != expected_rows:
        raise ValueError(
            f"manifest chunk_count {expected_rows} 与表行数 {row_count} 不一致"
        )
    existing_dim = store.vector_dim(table_name)
    if existing_dim != provider.dim:
        raise ValueError(
            f"表 vector 维度 {existing_dim} 与 provider.dim {provider.dim} 不一致"
        )

    old_rows = store.read_rows(table_name)
    old_names = manifest.fts.index_name if manifest.fts is not None else "fts_content"
    fts_present = (
        manifest.fts is not None
        and store.has_fts_index(table_name, name=old_names)
    )
    store.close()
    del store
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

    reused: dict[str, list[float]] = {}
    texts_to_embed: list[str] = []
    chunks_to_embed: list[Chunk] = []
    metadata_changed = False

    for chunk in chunks:
        row = old_by_id.get(chunk.chunk_id)
        if row is not None and row.get("chunk_hash") == chunk.chunk_hash:
            vector = [float(value) for value in row.get("vector", [])]
            if len(vector) != provider.dim:
                raise ValueError(
                    f"旧 chunk {chunk.chunk_id} 向量维度 {len(vector)}，期望 {provider.dim}"
                )
            reused[chunk.chunk_id] = vector
            if _changed_metadata(chunk, row, vector):
                metadata_changed = True
        else:
            texts_to_embed.append(embed_text(chunk))
            chunks_to_embed.append(chunk)

    changed = bool(
        added_records
        or updated_records
        or deleted_records
        or added_chunk_ids
        or updated_chunk_ids
        or deleted_chunk_ids
        or metadata_changed
        or not fts_present
    )

    result_counts = dict(
        table=table_name,
        record_count=len(records),
        chunk_count=len(chunks),
        added_records=len(added_records),
        updated_records=len(updated_records),
        deleted_records=len(deleted_records),
        unchanged_records=len(unchanged_records),
        added_chunks=len(added_chunk_ids),
        updated_chunks=len(updated_chunk_ids),
        deleted_chunks=len(deleted_chunk_ids),
        unchanged_chunks=len(unchanged_chunk_ids),
        embedded_chunks=len(texts_to_embed),
        reused_chunks=len(reused),
        changed=changed,
        promoted=False,
        index_hash=manifest.index_hash,
        index_dir=str(index_dir),
        manifest_path=str(manifest_path),
        staging_dir=None,
        staged_manifest_path=None,
        backup_index_dir=None,
        backup_manifest_path=None,
        warnings=tuple(exp_warnings + knowledge_warnings),
    )

    if not changed:
        logger.info(
            "event=index.update.no_changes records=%d chunks=%d",
            len(records),
            len(chunks),
        )
        return UpdateResult(**result_counts)

    if dry_run:
        preview = build_manifest(
            chunks,
            provider=provider,
            table=table_name,
            created_at=created_at,
        )
        result_counts["index_hash"] = preview.index_hash
        logger.info(
            "event=index.update.dry_run records=%d chunks=%d embed=%d reused=%d",
            len(records),
            len(chunks),
            len(texts_to_embed),
            len(reused),
        )
        return UpdateResult(**result_counts)

    new_vectors: dict[str, list[float]] = {}
    if texts_to_embed:
        started = perf_counter()
        vectors = provider.encode(texts_to_embed, batch_size=batch_size)
        _validate_vectors(
            vectors,
            expected_count=len(texts_to_embed),
            dim=provider.dim,
        )
        new_vectors = {
            chunk.chunk_id: [float(value) for value in vector]
            for chunk, vector in zip(chunks_to_embed, vectors)
        }
        logger.info(
            "event=index.update.embedding.completed chunks=%d duration_ms=%.1f",
            len(texts_to_embed),
            (perf_counter() - started) * 1000,
        )

    rows: list[dict[str, Any]] = []
    for chunk in chunks:
        vector = reused.get(chunk.chunk_id) or new_vectors.get(chunk.chunk_id)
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
        staging_store.write_table(table_name, rows, chunk_schema(provider.dim))
        written = staging_store.count_rows(table_name)
        if written != len(rows):
            raise RuntimeError(f"staging 写入 {written} 行，期望 {len(rows)} 行")

        fts_field = manifest.fts.field if manifest.fts is not None else "content"
        fts_name = manifest.fts.index_name if manifest.fts is not None else "fts_content"
        fts_tokenizer = manifest.fts.tokenizer if manifest.fts is not None else "icu"
        fts_language = manifest.fts.language if manifest.fts is not None else "English"
        staging_store.create_fts_index(
            table_name,
            fts_field,
            name=fts_name,
            tokenizer=fts_tokenizer,
            language=fts_language,
        )
        if not staging_store.has_fts_index(table_name, name=fts_name):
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
        chunks,
        provider=provider,
        table=table_name,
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
            len(records),
            len(chunks),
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
        len(records),
        len(chunks),
        len(texts_to_embed),
        len(reused),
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
    parser.add_argument("--dry-run", action="store_true")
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
        dry_run=args.dry_run,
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
