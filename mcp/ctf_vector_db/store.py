"""LanceDB storage adapter for exp chunks."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from .models import ExpChunk

TABLE_NAME = "exp_chunks"

_LOGGER = logging.getLogger("ctf_vector_db.store")


class StoreError(RuntimeError):
    """Raised when the vector store cannot complete an operation."""


class LanceDbStore:
    """Small LanceDB wrapper used by MCP tools.

    The dependency is imported lazily so loader/chunker tests can run without
    installing vector extras.
    """

    def __init__(self, index_dir: str | Path, table_name: str = TABLE_NAME) -> None:
        self.index_dir = Path(index_dir)
        self.table_name = table_name
        try:
            import lancedb  # type: ignore
        except ImportError as exc:
            raise StoreError("lancedb is not installed; install mcp[vector] first") from exc
        self._lancedb = lancedb
        self._db = lancedb.connect(str(self.index_dir))

    def replace_all(self, rows: list[dict[str, Any]]) -> int:
        """Drop and recreate the chunks table with rows."""

        if self.table_name in _table_names(self._db):
            self._db.drop_table(self.table_name)
        if not rows:
            return 0
        table = self._db.create_table(self.table_name, data=rows)
        _create_indexes(table)
        return len(rows)

    def add_rows(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        table = self._open_table()
        table.add(rows)
        _create_indexes(table)
        return len(rows)

    def delete_ids(self, ids: list[str]) -> int:
        if not ids or not self.table_exists():
            return 0
        escaped = ", ".join(repr(value) for value in ids)
        self._open_table().delete(f"id in ({escaped})")
        return len(ids)

    def table_exists(self) -> bool:
        return self.table_name in _table_names(self._db)

    def count_rows(self) -> int:
        if not self.table_exists():
            return 0
        return self._open_table().count_rows()

    def all_rows(self) -> list[dict[str, Any]]:
        if not self.table_exists():
            return []
        return self._open_table().to_arrow().to_pylist()

    def hybrid_search(
        self,
        *,
        query: str,
        vector: list[float],
        limit: int = 5,
        challenge: str | None = None,
        status: str | None = None,
        technique_tag: list[str] | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        if not self.table_exists():
            return []
        builder = self._open_table().search(query_type="hybrid").text(query).vector(vector)
        where = _where_clause(challenge=challenge, status=status, kind=kind, technique_tag=technique_tag)
        if where:
            builder = builder.where(where)
        return builder.limit(max(1, min(limit, 20))).to_list()

    def _open_table(self):
        if not self.table_exists():
            raise StoreError(f"LanceDB table does not exist: {self.table_name}")
        return self._db.open_table(self.table_name)


def chunk_to_row(chunk: ExpChunk, vector: list[float]) -> dict[str, Any]:
    """Serialize a chunk and dense vector into a LanceDB row."""

    return {
        "id": chunk.id,
        "content": chunk.content,
        "vector": vector,
        "challenge": chunk.challenge,
        "name": chunk.name,
        "technique": chunk.technique,
        "status": chunk.status,
        "technique_tag": chunk.technique_tag_text,
        "kind": chunk.kind,
        "approach": chunk.approach,
        "why_failed": chunk.why_failed,
        "lesson": chunk.lesson,
        "record_hash": chunk.record_hash,
        "version": chunk.version,
    }


def chunks_to_rows(chunks: list[ExpChunk], vectors: list[list[float]]) -> list[dict[str, Any]]:
    if len(chunks) != len(vectors):
        raise ValueError("chunks and vectors length mismatch")
    return [chunk_to_row(chunk, vector) for chunk, vector in zip(chunks, vectors)]


def _where_clause(
    *,
    challenge: str | None = None,
    status: str | None = None,
    kind: str | None = None,
    technique_tag: list[str] | None = None,
) -> str:
    clauses = []
    if challenge:
        clauses.append(f"challenge = {_sql_string(challenge)}")
    if status:
        clauses.append(f"status = {_sql_string(status)}")
    if kind:
        clauses.append(f"kind = {_sql_string(kind)}")
    for tag in technique_tag or []:
        clauses.append(f"technique_tag LIKE {_sql_string('%' + tag.lower() + '%')}")
    return " AND ".join(clauses)


def _sql_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _table_names(db) -> list[str]:
    if hasattr(db, "list_tables"):
        response = db.list_tables()
        if hasattr(response, "tables"):
            return list(response.tables)
        return list(response)
    return list(db.table_names())


def _create_indexes(table) -> None:
    """Best-effort index creation; LanceDB versions differ slightly here."""

    try:
        table.create_fts_index("content", replace=True)
    except Exception as exc:
        # FTS 支持随 LanceDB 版本/平台变化，这里保持 best-effort；但必须留痕，
        # 否则检索会静默退化成纯向量检索，指标下降时无人知道原因。
        _LOGGER.warning("FTS 索引创建失败，hybrid 检索将退化: %s", exc)

    for column in ("challenge", "status", "kind", "name", "technique_tag"):
        try:
            table.create_scalar_index(column, replace=True)
        except Exception as exc:
            # 标量索引缺失只影响过滤性能，不影响结果正确性。
            _LOGGER.warning("标量索引 %s 创建失败，过滤将退化为全表扫描: %s", column, exc)
