"""MCP stdio server entrypoint for ctf-vector-db."""

from __future__ import annotations

from typing import Any

from .tools import (
    build_exp_index,
    get_exp_record,
    index_status,
    list_exp_filters,
    search_exp,
    search_failures,
    search_success,
    update_exp_index,
)

SERVER_NAME = "ctf-vector-db"


def register_tools(mcp: Any) -> Any:
    """Register ctf-vector-db tools on a FastMCP-compatible object."""

    @mcp.tool(name="index_status", description="Show ctf-vector-db index status and optional exp staleness.")
    def index_status_tool(check_exp: bool = False) -> dict[str, Any]:
        return index_status(check_exp=check_exp)

    @mcp.tool(name="build_exp_index", description="Build the exp vector index. Use dry_run first to verify counts.")
    def build_exp_index_tool(exp_dir: str | None = None, dry_run: bool = True) -> dict[str, Any]:
        return build_exp_index(exp_dir=exp_dir, dry_run=dry_run)

    @mcp.tool(name="update_exp_index", description="Incrementally update exp index from JSONL record changes.")
    def update_exp_index_tool(exp_dir: str | None = None, dry_run: bool = True) -> dict[str, Any]:
        return update_exp_index(exp_dir=exp_dir, dry_run=dry_run)

    @mcp.tool(name="search_exp", description="Search all reusable exp chunks.")
    def search_exp_tool(
        query: str,
        challenge: str | None = None,
        technique_tag: list[str] | None = None,
        status: str | None = None,
        limit: int = 5,
    ) -> dict[str, Any]:
        return search_exp(
            query=query,
            challenge=challenge,
            technique_tag=technique_tag,
            status=status,
            limit=limit,
        )

    @mcp.tool(name="search_success", description="Search only successful access-N exp chunks.")
    def search_success_tool(
        query: str,
        challenge: str | None = None,
        technique_tag: list[str] | None = None,
        status: str | None = None,
        limit: int = 5,
    ) -> dict[str, Any]:
        return search_success(
            query=query,
            challenge=challenge,
            technique_tag=technique_tag,
            status=status,
            limit=limit,
        )

    @mcp.tool(name="search_failures", description="Search only failed-attempt fail-N exp chunks.")
    def search_failures_tool(
        query: str,
        challenge: str | None = None,
        technique_tag: list[str] | None = None,
        status: str | None = None,
        limit: int = 5,
    ) -> dict[str, Any]:
        return search_failures(
            query=query,
            challenge=challenge,
            technique_tag=technique_tag,
            status=status,
            limit=limit,
        )

    @mcp.tool(name="get_exp_record", description="Get full record chunk by id or name/challenge.")
    def get_exp_record_tool(
        id: str | None = None,
        name: str | None = None,
        challenge: str | None = None,
    ) -> dict[str, Any]:
        return get_exp_record(id=id, name=name, challenge=challenge)

    @mcp.tool(name="list_exp_filters", description="List available exp search filters.")
    def list_exp_filters_tool() -> dict[str, Any]:
        return list_exp_filters()

    return mcp


def create_server() -> Any:
    """Create and configure the stdio MCP server.

    The import is intentionally lazy so non-MCP tests can run without the mcp
    optional dependency installed.
    """

    try:
        from mcp.server.fastmcp import FastMCP  # type: ignore
    except ImportError as exc:
        raise RuntimeError("mcp is not installed; install mcp[mcp] or the mcp extra first") from exc

    return register_tools(FastMCP(SERVER_NAME))


def main() -> None:
    create_server().run()


if __name__ == "__main__":
    main()
