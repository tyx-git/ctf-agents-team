"""``python -m src`` 入口：默认启动 stdio 服务器，``--check`` 只做自检。"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from . import SERVER_NAME, __version__
from .bootstrap import ensure_rag_src, rag_api


def _check() -> int:
    """检查路径、SDK 与索引状态；索引缺失不算失败（CI 里没有索引）。"""

    print(f"{SERVER_NAME} {__version__}")
    try:
        src = ensure_rag_src()
    except RuntimeError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 1
    print(f"[ok] rag/src: {src}")

    try:
        # 与 server.py 用同一套探测，避免 2.x（只有 MCPServer）被误报未安装
        from .server import _server_class

        _server_class()
    except ImportError:
        print("[!] MCP SDK 未安装：pip install -e .")
    else:
        print("[ok] MCP SDK")

    api = rag_api()
    try:
        payload = api.status()
    except api.RagApiError as exc:
        print(f"[x] {exc.code}: {exc.message}", file=sys.stderr)
        return 1

    index = payload["index"]
    if payload["ok"]:
        print(
            f"[ok] 索引：records={index['record_count']} "
            f"chunks={index['chunk_count']}（创建于 {index['created_at']}）"
        )
    else:
        print(f"[!] 索引不可用：{index['index_dir']}")
    corpus = payload["corpus"]
    print(
        f"[ok] 语料：exp {corpus['exp_files']} 文件 / "
        f"{corpus['indexed_exp_records']} 条记录；knowledge "
        f"{corpus['knowledge_files']} 篇 / {corpus['indexed_knowledge_records']} 篇入库"
    )
    # 顺手跑一次只读 check，提示索引是否落后（不写盘、不加载模型）。
    try:
        diff = api.check()
    except api.RagApiError as exc:
        print(f"[!] 无法检查增量差异：{exc.code}: {exc.message}")
    else:
        if diff["changed"]:
            print(
                f"[!] 索引落后于语料：records +{diff['added_records']} "
                f"~{diff['updated_records']} -{diff['deleted_records']}，"
                f"待嵌入 chunk {diff['pending_embed_chunks']}；可运行 update"
            )
        else:
            print("[ok] 索引与语料一致（无增量差异）")
    for warning in payload["warnings"]:
        print(f"[!] {warning}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src", description="把 ctfrag RAG API 暴露为 MCP 工具"
    )
    parser.add_argument(
        "--check", action="store_true", help="只做自检（路径/SDK/索引），不启动服务器"
    )
    args = parser.parse_args(argv)

    if args.check:
        return _check()

    from .server import main as serve

    try:
        serve()
    except ImportError as exc:
        print(f"[x] 无法启动：{exc}；请先 pip install -e .", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
