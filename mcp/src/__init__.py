"""ctfrag MCP 服务器（``src`` 包）。

本包只做一件事：把 ``rag/src/api`` 的函数包装成 MCP 工具，交给模型调用。
它不解析语料、不碰 LanceDB、不加载模型——所有检索逻辑都在 RAG 侧。

启动方式（在 ``mcp/`` 目录下）：``python -m src``。
"""

SERVER_NAME = "ctfrag"
__version__ = "1.0.0"

__all__ = ["SERVER_NAME", "__version__"]
