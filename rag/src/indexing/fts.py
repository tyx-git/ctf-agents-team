"""在已有向量表上单独创建 FTS 索引，不重新生成 embedding。"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from log import configure_logging, get_logger, log_operation
from stores.lance import LanceChunkStore

from indexing.manifest import (
    MANIFEST_SCHEMA_VERSION,
    FtsInfo,
    load_manifest,
    write_manifest,
)

logger = get_logger(__name__)


@dataclass(frozen=True)
class FtsBuildResult:
    """FTS 索引构建结果。"""

    table: str
    field: str
    index_name: str
    tokenizer: str
    language: str
    manifest_path: str


@log_operation("index.fts")
def add_fts_index(
    *,
    index_dir: str | Path,
    manifest_path: str | Path,
    table_name: str = "chunks",
    field: str = "content",
    index_name: str = "fts_content",
    tokenizer: str = "icu",
    language: str = "English",
) -> FtsBuildResult:
    """为现有表补建 FTS 索引，并把配置写回 manifest。"""

    manifest = load_manifest(manifest_path)
    if manifest.table != table_name:
        raise ValueError(
            f"manifest 表名 {manifest.table!r} 与请求的 {table_name!r} 不一致"
        )

    store = LanceChunkStore(index_dir)
    if not store.table_exists(table_name):
        raise ValueError(f"索引表不存在: {Path(index_dir) / table_name}")

    expected_rows = int(manifest.counts.get("chunk_count", -1))
    actual_rows = store.count_rows(table_name)
    if expected_rows != actual_rows:
        raise ValueError(
            f"manifest chunk_count {expected_rows} 与表行数 {actual_rows} 不一致"
        )

    store.create_fts_index(
        table_name,
        field,
        name=index_name,
        tokenizer=tokenizer,
        language=language,
        replace=True,
    )
    if not store.has_fts_index(table_name, index_name):
        raise RuntimeError(f"FTS 索引创建后不可见: {index_name}")

    fts = FtsInfo(
        field=field,
        index_name=index_name,
        tokenizer=tokenizer,
        language=language,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    write_manifest(
        manifest_path,
        replace(
            manifest,
            schema_version=MANIFEST_SCHEMA_VERSION,
            fts=fts,
        ),
    )
    # 补建成功后必须留下配置痕迹：检索侧靠 manifest.fts 判断能否走 FTS。
    logger.info(
        "event=index.fts.manifest_updated table=%s index=%s field=%s tokenizer=%s language=%s",
        table_name,
        index_name,
        field,
        tokenizer,
        language,
    )
    return FtsBuildResult(
        table=table_name,
        field=field,
        index_name=index_name,
        tokenizer=tokenizer,
        language=language,
        manifest_path=str(Path(manifest_path)),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """命令行入口：给已有索引补建 FTS。"""

    repo_root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description="Add an FTS index to an existing CTF RAG index")
    parser.add_argument(
        "--index-dir",
        default=str(repo_root / "rag" / "data" / "lancedb"),
    )
    parser.add_argument(
        "--manifest",
        default=str(repo_root / "rag" / "data" / "index_manifest.json"),
    )
    parser.add_argument("--table", default="chunks")
    parser.add_argument("--field", default="content")
    parser.add_argument("--name", default="fts_content")
    parser.add_argument("--tokenizer", default="icu")
    parser.add_argument("--language", default="English")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    # 与 build 入口一致：日志由入口开启，库函数只发事件。
    configure_logging()
    result = add_fts_index(
        index_dir=args.index_dir,
        manifest_path=args.manifest,
        table_name=args.table,
        field=args.field,
        index_name=args.name,
        tokenizer=args.tokenizer,
        language=args.language,
    )
    if args.json:
        print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    else:
        print(
            f"created FTS {result.index_name} on {result.table}.{result.field} "
            f"({result.tokenizer}/{result.language}) -> {result.manifest_path}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
