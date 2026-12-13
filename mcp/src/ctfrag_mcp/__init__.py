"""ctfrag MCP 服务器。

本包只做一件事：把 ``rag/src/api`` 的五个函数包装成 MCP 工具，交给模型调用。
它不解析语料、不碰 LanceDB、不加载模型——所有检索逻辑都在 RAG 侧。
"""

SERVER_NAME = "ctfrag"
__version__ = "1.0.0"

__all__ = ["SERVER_NAME", "__version__"]
