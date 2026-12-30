"""服务器层测试：只验证工具注册，不启动 stdio 传输。

MCP SDK 未安装时整文件跳过（CI 会先安装）；工具行为见 test_tools.py。
"""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("mcp.server")

from src import server  # noqa: E402


EXPECTED_TOOLS = [
    "status",
    "facets",
    "search",
    "get_record",
    "check",
    "update",
]


def _schema(tool) -> dict:
    """兼容 MCP SDK 1.x（inputSchema）与 2.x（input_schema）。"""

    return getattr(tool, "inputSchema", None) or getattr(tool, "input_schema")


def _properties(schema: dict) -> dict:
    """取出参数 properties：2.x 平铺，1.x 可能包在 ``$defs`` 里。"""

    if "properties" in schema:
        return schema["properties"]
    for definition in (schema.get("$defs") or schema.get("definitions") or {}).values():
        if isinstance(definition, dict) and "properties" in definition:
            return definition["properties"]
    return {}


def test_server_registers_six_tools() -> None:
    instance = server.create_server()
    tools = asyncio.run(instance.list_tools())
    names = [tool.name for tool in tools]

    assert names == EXPECTED_TOOLS


def test_server_name() -> None:
    assert server.create_server().name == "ctfrag"


def test_search_tool_schema() -> None:
    instance = server.create_server()
    by_name = {tool.name: tool for tool in asyncio.run(instance.list_tools())}

    schema = _schema(by_name["search"])
    properties = _properties(schema)
    assert set(properties) == {
        "query",
        "limit",
        "challenge",
        "source_type",
        "kind",
        "status",
        "failures",
    }
    assert properties["limit"]["default"] == 5
    assert properties["failures"]["default"] is False


def test_check_and_update_take_no_arguments() -> None:
    """check/update 语义独立，不接受参数，避免用开关切换行为。"""

    instance = server.create_server()
    by_name = {tool.name: tool for tool in asyncio.run(instance.list_tools())}

    assert _properties(_schema(by_name["check"])) == {}
    assert _properties(_schema(by_name["update"])) == {}


def test_tool_descriptions_are_chinese() -> None:
    instance = server.create_server()
    by_name = {tool.name: tool for tool in asyncio.run(instance.list_tools())}

    for name in EXPECTED_TOOLS:
        assert any("\u4e00" <= char <= "\u9fff" for char in (by_name[name].description or ""))
