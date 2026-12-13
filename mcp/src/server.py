"""MCP stdio 服务器：只注册工具，不实现检索。

启动方式（在 ``mcp/`` 目录下）：``python -m src``。

工具实现见 :mod:`.tools`；``FastMCP`` 只在真正启动时导入，因此没装 MCP SDK
也能 import 本模块、跑工具层单测。
"""

from __future__ import annotations

from typing import Any

from . import SERVER_NAME
from .bootstrap import ensure_rag_src
from .tools import check, facets, get_record, search, status, update

_INSTRUCTIONS = (
    "CTF 经验库与知识库检索。流程：先 status 确认 ok=true 且没有过期告警；"
    "不确定过滤值就 facets；用 search 找相似题/技术链（failures=true 查失败教训）；"
    "需要完整记录时用 get_record。索引落后于语料时，先 check 看具体差异，"
    "确认后再 update 写盘。"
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
    """构造 MCP 服务器并注册六个工具；未安装 SDK 时抛 ImportError。"""

    server_class = _server_class()

    ensure_rag_src()
    server = server_class(SERVER_NAME, instructions=_INSTRUCTIONS)
    server.tool(name="status")(status)
    server.tool(name="facets")(facets)
    server.tool(name="search")(search)
    server.tool(name="get_record")(get_record)
    server.tool(name="check")(check)
    server.tool(name="update")(update)
    return server


def main() -> None:
    """启动 stdio 服务器；RAG 侧事件写 ``rag/log/rag.log``。"""

    ensure_rag_src()
    from log import configure_logging

    configure_logging()
    create_server().run()
