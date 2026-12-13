"""LanceDB 持久化适配：建表、读取向量、FTS 索引与连接释放。"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import lancedb
import pyarrow as pa


class LanceChunkStore:
    """一个本地 LanceDB 目录，表名由调用方指定。"""

    def __init__(self, index_dir: str | Path) -> None:
        self.index_dir = Path(index_dir)
        self.index_dir.mkdir(parents=True, exist_ok=True)
        self._db = lancedb.connect(str(self.index_dir))

    def write_table(
        self,
        table_name: str,
        rows: list[dict[str, Any]],
        schema: pa.Schema,
    ) -> None:
        """全量覆盖目标表；M3 的 build 只做全量构建。"""

        if not rows:
            raise ValueError("cannot write an empty table")
        self._db.create_table(
            table_name,
            data=rows,
            schema=schema,
            mode="overwrite",
        )

    def count_rows(self, table_name: str) -> int:
        return self._db.open_table(table_name).count_rows()

    def read_arrow(
        self,
        table_name: str,
        *,
        columns: Sequence[str] | None = None,
    ) -> pa.Table:
        """读取整表为 Arrow Table；columns 用于跳过 vector 等大列。"""

        table = self._db.open_table(table_name).to_arrow()
        if columns is not None:
            table = table.select(
                [name for name in columns if name in table.column_names]
            )
        return table

    def read_rows(
        self,
        table_name: str,
        *,
        columns: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """读取整表为 dict 行；增量更新用它复用旧向量。"""

        return self.read_arrow(table_name, columns=columns).to_pylist()

    def close(self) -> None:
        """释放连接，供 Windows 下切换索引目录前调用。"""

        close = getattr(self._db, "close", None)
        if close is not None:
            close()

    def vector_dim(self, table_name: str) -> int:
        """读取已有表 vector 列的固定维度。"""

        vector_type = self._db.open_table(table_name).schema.field("vector").type
        return vector_type.list_size

    def table_exists(self, table_name: str) -> bool:
        # LanceDB 0.42 的 table_exists 接收标识符列表，不是裸字符串。
        return self._db.table_exists([table_name])

    def drop_table(self, table_name: str) -> None:
        if self.table_exists(table_name):
            self._db.drop_table(table_name)

    def create_fts_index(
        self,
        table_name: str,
        field: str = "content",
        *,
        name: str = "fts_content",
        tokenizer: str = "icu",
        language: str = "English",
        replace: bool = True,
    ) -> None:
        """在已有表上创建 FTS 索引；只索引单个文本字段。"""

        table = self._db.open_table(table_name)
        table.create_fts_index(
            field,
            name=name,
            base_tokenizer=tokenizer,
            language=language,
            stem=False,
            remove_stop_words=False,
            ascii_folding=False,
            replace=replace,
        )

    def has_fts_index(self, table_name: str, name: str = "fts_content") -> bool:
        """判断表上是否已有指定名字的 FTS 索引。"""

        table = self._db.open_table(table_name)
        return any(
            getattr(index, "name", None) == name
            and getattr(index, "index_type", None) == "FTS"
            for index in table.list_indices()
        )
