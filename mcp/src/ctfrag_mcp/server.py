"""MCP stdio 服务器：只注册工具，不实现检索。

启动方式：

- ``python -m ctfrag_mcp``（无需安装，仓库内直接跑）
- 或装好后 ``ctfrag-mcp``

工具实现见 :mod:`ctfrag_mcp.tools`；``FastMCP`` 只在真正启动时导入，因此
没装 MCP SDK 也能 import 本模块、跑工具层单测。
"""

from __future__ import annotations

from typing import Any

from ctfrag_mcp import SERVER_NAME
from ctfrag_mcp.bootstrap import ensure_rag_src
from ctfrag_mcp.tools import (
    rag_facets,
    rag_get_record,
    rag_search,
    rag_status,
    rag_update,
)

_INSTRUCTIONS = (
    "CTF 经验库与知识库检索。流程：先 rag_status 确认 ok=true 且没有过期告警；"
    "不确定过滤值就 rag_facets；用 rag_search 找相似题/技术链（failures=true 查失败教训）；"
    "需要完整记录时用 rag_get_record。索引落后于语料时先 rag_update(dry_run=true) 看差异，"
    "确认后再 dry_run=false。"
)


def _server_class() -> Any:
    """取 MCP SDK 的服务器类：1.x 叫 FastMCP，2.x 改名为 MCPServer。"""

    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        try:
            from mcp.server.mcpserver import MCPServer as FastMCP
        except ImportError as exc:
            raise ImportError(
                "未安装 MCP SDK；在 mcp/ 下执行 pip install -e ."
            ) from exc
    return FastMCP


def create_server() -> Any:
    """构造 MCP 服务器并注册五个工具；未安装 SDK 时抛 ImportError。"""

    server_class = _server_class()

    ensure_rag_src()
    server = server_class(SERVER_NAME, instructions=_INSTRUCTIONS)
    server.tool(name="rag_status")(rag_status)
    server.tool(name="rag_facets")(rag_facets)
    server.tool(name="rag_search")(rag_search)
    server.tool(name="rag_get_record")(rag_get_record)
    server.tool(name="rag_update")(rag_update)
    return server


def main() -> None:
    """启动 stdio 服务器；RAG 侧事件写 ``rag/log/rag.log``。"""

    ensure_rag_src()
    from log import configure_logging

    configure_logging()
    create_server().run()
