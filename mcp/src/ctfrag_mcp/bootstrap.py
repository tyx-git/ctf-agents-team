"""把 ``rag/src`` 接进 ``sys.path``，让 MCP 服务器复用 RAG 的对外 API。

RAG 侧模块之间用顶层包名互相 import（``from retrieval.hybrid import ...``），
所以必须让 ``rag/src`` 出现在 ``sys.path`` 里。这里集中处理，别处不要再改
``sys.path``。

覆盖方式：设置 ``CTFRAG_SRC`` 指向另一个 ``rag/src``（例如测试沙箱）。
"""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from types import ModuleType

SRC_ENV = "CTFRAG_SRC"


def rag_src_dir() -> Path:
    """返回 ``rag/src`` 的绝对路径；优先读 ``CTFRAG_SRC``。"""

    override = os.environ.get(SRC_ENV)
    if override:
        return Path(override).expanduser().resolve()
    # ctfrag_mcp/bootstrap.py -> ctfrag_mcp -> src -> mcp -> 仓库根 -> rag/src
    return Path(__file__).resolve().parents[3] / "rag" / "src"


def ensure_rag_src() -> Path:
    """校验目录结构并把它插到 ``sys.path`` 最前面；幂等。"""

    src = rag_src_dir()
    if not (src / "api" / "api.py").is_file():
        raise RuntimeError(
            f"找不到 rag/src（期望 {src / 'api' / 'api.py'}）；"
            f"可用环境变量 {SRC_ENV} 指定实际位置"
        )
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    return src


def rag_api() -> ModuleType:
    """导入并返回 RAG 的 ``api`` 包；首次调用会先修好 ``sys.path``。"""

    ensure_rag_src()
    return importlib.import_module("api")
