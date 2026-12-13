"""基于 LanceDB 原生 FTS 的关键词召回。"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Mapping, Sequence

import lancedb

from indexing.manifest import load_manifest
from retrieval.dense import IndexMismatchError, RetrievedChunk, build_where


class FtsRetriever:
    """打开一个已建 FTS 索引的 chunk 表并做 BM25 检索。"""

    def __init__(
        self,
        index_dir: str | Path,
        manifest_path: str | Path,
        *,
        table_name: str = "chunks",
        index_name: str = "fts_content",
    ) -> None:
        self.index_dir = Path(index_dir)
        self.manifest = load_manifest(manifest_path)
        self.table_name = table_name
        self.index_name = index_name

        if self.manifest.table != table_name:
            raise IndexMismatchError(
                f"manifest 表名 {self.manifest.table!r} 与请求的 {table_name!r} 不一致"
            )
        if self.manifest.fts is None:
            raise IndexMismatchError(
                "manifest 没有 FTS 信息；请先运行 indexing.fts 建索引"
            )
        if self.manifest.fts.index_name != index_name:
            raise IndexMismatchError(
                f"manifest FTS 索引名 {self.manifest.fts.index_name!r} 与请求的 {index_name!r} 不一致"
            )

        db = lancedb.connect(str(self.index_dir))
        if not db.table_exists([table_name]):
            raise IndexMismatchError(f"索引表不存在: {self.index_dir / table_name}")
        self._db = db
        self._closed = False
        self._table = db.open_table(table_name)
        expected_rows = int(self.manifest.counts.get("chunk_count", -1))
        actual_rows = self._table.count_rows()
        if expected_rows != actual_rows:
            raise IndexMismatchError(
                f"manifest chunk_count {expected_rows} 与表行数 {actual_rows} 不一致"
            )

        names = {
            getattr(index, "name", None)
            for index in self._table.list_indices()
            if getattr(index, "index_type", None) == "FTS"
        }
        if index_name not in names:
            raise IndexMismatchError(
                f"表 {table_name!r} 上找不到 FTS 索引 {index_name!r}"
            )

    def close(self) -> None:
        """释放 LanceDB 连接；增量更新替换索引目录前必须调用（Windows 句柄）。"""

        if self._closed:
            return
        self._closed = True
        close = getattr(self._db, "close", None)
        if close is not None:
            close()

    def search(
        self,
        query: str,
        *,
        limit: int = 50,
        filters: Mapping[str, str | Sequence[str]] | None = None,
    ) -> list[RetrievedChunk]:
        """按 BM25 分数降序返回 chunk。"""

        if not query.strip():
            raise ValueError("query 不能为空")
        if limit <= 0:
            raise ValueError("limit must be positive")

        where = build_where(filters)
        builder = self._table.search(
            query,
            query_type="fts",
            fts_columns=self.manifest.fts.field,
        )
        if where:
            builder = builder.where(where)
        rows = builder.limit(limit).to_list()

        results: list[RetrievedChunk] = []
        for row in rows:
            score = float(row["_score"])
            if not math.isfinite(score):
                continue
            results.append(
                RetrievedChunk(
                    chunk_id=row["chunk_id"],
                    record_id=row["record_id"],
                    score=score,
                    source_type=row["source_type"],
                    source_path=row["source_path"],
                    source_line=int(row["source_line"]),
                    kind=row["kind"],
                    evidence_role=row["evidence_role"],
                    name=row["name"],
                    content=row["content"],
                    technique=row.get("technique", ""),
                    status=row.get("status", ""),
                    tags=tuple(row.get("tags", ())),
                )
            )
        return results
