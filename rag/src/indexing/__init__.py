"""索引层：schema 与 manifest。

全量构建请直接导入 ``indexing.build``；包初始化不导入 build，避免
``python -m indexing.build`` 触发重复导入警告。
"""

from indexing.manifest import IndexManifest, load_manifest
from indexing.schema import CHUNK_COLUMNS, chunk_schema, chunk_to_row

__all__ = [
    "CHUNK_COLUMNS",
    "IndexManifest",
    "chunk_schema",
    "chunk_to_row",
    "load_manifest",
]
