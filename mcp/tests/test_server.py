import pytest

from ctf_vector_db.server import SERVER_NAME, create_server, register_tools


class FakeMCP:
    def __init__(self):
        self.tools = {}

    def tool(self, name=None, description=None):
        def decorator(func):
            self.tools[name or func.__name__] = {"func": func, "description": description}
            return func

        return decorator


def test_server_name_is_fixed_for_registration():
    assert SERVER_NAME == "ctf-vector-db"


def test_register_tools_registers_foundational_tools():
    fake = FakeMCP()

    returned = register_tools(fake)

    assert returned is fake
    assert set(fake.tools) == {
        "index_status",
        "build_exp_index",
        "update_exp_index",
        "search_exp",
        "search_success",
        "search_failures",
        "get_exp_record",
        "list_exp_filters",
    }
    assert fake.tools["index_status"]["description"]
    assert fake.tools["build_exp_index"]["description"]
    assert fake.tools["update_exp_index"]["description"]
    assert fake.tools["search_exp"]["description"]


def test_registered_build_tool_defaults_to_dry_run():
    fake = FakeMCP()
    register_tools(fake)

    result = fake.tools["build_exp_index"]["func"]()

    assert result["dry_run"] is True
    assert result["record_count"] == 34
    assert result["chunk_count"] == 274


def test_create_server_reports_missing_optional_dependency_if_unavailable():
    try:
        from mcp.server.fastmcp import FastMCP  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError, match="mcp is not installed"):
            create_server()
    else:
        server = create_server()
        assert server is not None
