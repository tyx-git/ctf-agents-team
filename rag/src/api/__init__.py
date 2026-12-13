"""RAG 对外 API 包。

调用方（统一 CLI、MCP 服务器、外部脚本）只从这里导入。内部的
``indexing`` / ``retrieval`` / ``stores`` 属于实现细节，签名与返回结构可能
调整；本包承诺的是稳定的函数名、参数与 JSON 友好返回。

``build`` 刻意不导出：全量重建只给人用；日常 ``check`` 看差异、``update`` 写盘。
"""

from api.api import (
    API_VERSION,
    ApiConfig,
    RagApiError,
    check,
    default_config,
    facets,
    get_record,
    search,
    status,
    update,
)

__all__ = [
    "API_VERSION",
    "ApiConfig",
    "RagApiError",
    "check",
    "default_config",
    "facets",
    "get_record",
    "search",
    "status",
    "update",
]
