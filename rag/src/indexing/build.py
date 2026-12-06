"""全量构建 chunk 索引：解析 -> 切块 -> embedding -> LanceDB -> manifest。"""

from __future__ import annotations

import argparse
import json
import math
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Sequence

from chunking import chunk_records, embed_text
from contracts import Chunk
from embeddings.base import EmbeddingProvider
from embeddings.bge_m3 import BgeM3EmbeddingProvider
from indexing.manifest import FtsInfo, build_manifest, write_manifest
from indexing.schema import chunk_schema, chunk_to_row
from log import configure_logging, get_logger, log_operation
from sources.exp import load_exp_records
from sources.knowledge import load_knowledge_docs
from stores.lance import LanceChunkStore

logger = get_logger(__name__)


@dataclass(frozen=True)
class BuildResult:
    """一次全量构建的可打印结果。"""

    table: str
    record_count: int
    chunk_count: int
    index_hash: str
    manifest_path: str
    index_dir: str
    warnings: tuple[str, ...]


def _validate_vectors(
    vectors: Sequence[Sequence[float]],
    *,
    expected_count: int,
    dim: int,
) -> None:
    if len(vectors) != expected_count:
        raise ValueError(f"embedding 返回 {len(vectors)} 条，期望 {expected_count} 条")
    for index, vector in enumerate(vectors):
        if len(vector) != dim:
            raise ValueError(f"第 {index} 条向量维度 {len(vector)}，期望 {dim}")
        if any(not math.isfinite(float(value)) for value in vector):
            raise ValueError(f"第 {index} 条向量包含非有限值")


@log_operation("index.build")
def build_index(
    *,
    exp_dir: str | Path,
    knowledge_dir: str | Path,
    index_dir: str | Path,
    manifest_path: str | Path,
    provider: EmbeddingProvider,
    table_name: str = "chunks",
    batch_size: int = 32,
    created_at: str | None = None,
    create_fts: bool = True,
    fts_tokenizer: str = "icu",
    fts_language: str = "English",
    fts_name: str = "fts_content",
) -> BuildResult:
    """全量重建索引；失败时不会留下半份 manifest。"""

    exp_records, exp_warnings = load_exp_records(Path(exp_dir))
    knowledge_docs, knowledge_warnings = load_knowledge_docs(Path(knowledge_dir))
    records = [*exp_records, *knowledge_docs]
    logger.info(
        "event=index.build.sources_loaded exp_records=%d knowledge_docs=%d warnings=%d",
        len(exp_records),
        len(knowledge_docs),
        len(exp_warnings) + len(knowledge_warnings),
    )
    if not records:
        raise ValueError("exp 与 knowledge 都没有可索引记录")

    chunks = chunk_records(records)
    if not chunks:
        raise ValueError("切块结果为空")
    chunk_ids = [chunk.chunk_id for chunk in chunks]
    if len(set(chunk_ids)) != len(chunk_ids):
        duplicates = sorted({chunk_id for chunk_id in chunk_ids if chunk_ids.count(chunk_id) > 1})
        raise ValueError(f"chunk_id 重复: {duplicates[:5]}")

    texts = [embed_text(chunk) for chunk in chunks]
    # embedding 是整条链路里最慢的一步，单独计时；不逐 batch 打日志，避免刷屏。
    logger.info("event=index.build.embedding.started chunk_count=%d", len(texts))
    embedding_started = perf_counter()
    vectors = provider.encode(texts, batch_size=batch_size)
    logger.info(
        "event=index.build.embedding.completed chunk_count=%d batch_size=%d duration_ms=%.1f",
        len(texts),
        batch_size,
        (perf_counter() - embedding_started) * 1000,
    )
    _validate_vectors(vectors, expected_count=len(chunks), dim=provider.dim)

    store = LanceChunkStore(index_dir)
    if store.table_exists(table_name):
        existing_dim = store.vector_dim(table_name)
        if existing_dim != provider.dim:
            raise ValueError(
                f"现有索引向量维度 {existing_dim} 与 provider.dim {provider.dim} 不一致；"
                f"请删除 {store.index_dir} 后重建"
            )

    rows = [chunk_to_row(chunk, vector) for chunk, vector in zip(chunks, vectors)]
    # 写表与建 FTS 最容易受 LanceDB 版本、磁盘和平台差异影响，分别计时。
    write_started = perf_counter()
    store.write_table(table_name, rows, chunk_schema(provider.dim))
    written = store.count_rows(table_name)
    if written != len(rows):
        raise RuntimeError(f"LanceDB 写入 {written} 行，期望 {len(rows)} 行")
    logger.info(
        "event=index.build.table_written rows=%d duration_ms=%.1f",
        written,
        (perf_counter() - write_started) * 1000,
    )

    fts: FtsInfo | None = None
    if create_fts:
        fts_started = perf_counter()
        store.create_fts_index(
            table_name,
            "content",
            name=fts_name,
            tokenizer=fts_tokenizer,
            language=fts_language,
        )
        fts = FtsInfo(
            field="content",
            index_name=fts_name,
            tokenizer=fts_tokenizer,
            language=fts_language,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        logger.info(
            "event=index.build.fts_created index=%s tokenizer=%s language=%s duration_ms=%.1f",
            fts_name,
            fts_tokenizer,
            fts_language,
            (perf_counter() - fts_started) * 1000,
        )

    manifest = build_manifest(
        chunks,
        provider=provider,
        table=table_name,
        created_at=created_at,
        fts=fts,
    )
    write_manifest(manifest_path, manifest)
    logger.info(
        "event=index.build.manifest_written records=%d chunks=%d index_hash=%s warnings=%d",
        manifest.counts["record_count"],
        manifest.counts["chunk_count"],
        manifest.index_hash,
        len(exp_warnings) + len(knowledge_warnings),
    )

    return BuildResult(
        table=table_name,
        record_count=manifest.counts["record_count"],
        chunk_count=manifest.counts["chunk_count"],
        index_hash=manifest.index_hash,
        manifest_path=str(Path(manifest_path)),
        index_dir=str(Path(index_dir)),
        warnings=tuple(exp_warnings + knowledge_warnings),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """命令行入口；默认使用 ``rag/bge-m3`` 的 ONNX 模型。"""

    repo_root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description="Build the CTF RAG chunk index")
    parser.add_argument("--exp", default=str(repo_root / "exp"), help="exp 目录")
    parser.add_argument("--knowledge", default=str(repo_root / "knowledge"), help="knowledge 目录")
    parser.add_argument(
        "--index-dir",
        default=str(repo_root / "rag" / "data" / "lancedb"),
        help="LanceDB 目录",
    )
    parser.add_argument(
        "--manifest",
        default=str(repo_root / "rag" / "data" / "index_manifest.json"),
        help="manifest 输出路径",
    )
    parser.add_argument("--table", default="chunks", help="LanceDB 表名")
    parser.add_argument(
        "--model",
        default=str(repo_root / "rag" / "bge-m3"),
        help="bge-m3 模型目录",
    )
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--fts-tokenizer", default="icu")
    parser.add_argument("--fts-language", default="English")
    parser.add_argument("--fts-name", default="fts_content")
    parser.add_argument(
        "--no-fts",
        action="store_true",
        help="只建向量表，不建 FTS 索引",
    )
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)

    # 日志始终开启：入口固定配置一次，库函数本身不碰 handler。
    configure_logging()
    provider = BgeM3EmbeddingProvider(
        args.model,
        max_length=args.max_length,
        threads=args.threads,
    )
    result = build_index(
        exp_dir=args.exp,
        knowledge_dir=args.knowledge,
        index_dir=args.index_dir,
        manifest_path=args.manifest,
        provider=provider,
        table_name=args.table,
        batch_size=args.batch_size,
        create_fts=not args.no_fts,
        fts_tokenizer=args.fts_tokenizer,
        fts_language=args.fts_language,
        fts_name=args.fts_name,
    )
    if args.json:
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    else:
        print(
            f"indexed {result.record_count} records / {result.chunk_count} chunks "
            f"-> {result.index_dir} ({result.table}), manifest {result.manifest_path}"
        )
        if result.warnings:
            print(f"warnings: {len(result.warnings)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
