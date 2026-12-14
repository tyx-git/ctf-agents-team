"""统一 CLI：``python -m api <command>``。

六个对外命令与 API 一一对应：``status`` / ``facets`` / ``search`` /
``get`` / ``check`` / ``update``；``build`` 只给人用，需要显式 ``--yes``。
``check`` 只报告增量差异、``update`` 真正写盘，两者语义独立、不靠开关切换。

默认输出人类可读摘要，``--json`` 输出与 API 返回完全一致的 JSON，便于脚本
消费。日志进 ``rag/log/rag.log``，stdout 只留给结果本身。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, Sequence

import term
from api import (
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
from api.api import _build
from log import configure_logging


def _add_common(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("路径覆盖")
    group.add_argument("--index-dir", type=Path, default=None, help="LanceDB 目录")
    group.add_argument("--manifest", type=Path, default=None, help="manifest 路径")
    group.add_argument("--model", type=Path, default=None, help="bge-m3 ONNX 目录")
    group.add_argument("--exp-dir", type=Path, default=None, help="exp 目录")
    group.add_argument("--knowledge-dir", type=Path, default=None, help="knowledge 目录")
    parser.add_argument("--json", action="store_true", help="输出 JSON")


def _config(args: argparse.Namespace) -> ApiConfig:
    base = default_config()
    overrides = {
        "index_dir": args.index_dir,
        "manifest_path": args.manifest,
        "model_dir": args.model,
        "exp_dir": args.exp_dir,
        "knowledge_dir": args.knowledge_dir,
    }
    return replace(base, **{key: value for key, value in overrides.items() if value is not None})


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m api",
        description="CTF RAG 对外 API 命令行",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    status_parser = subparsers.add_parser("status", help="索引健康与语料新鲜度")
    _add_common(status_parser)

    facets_parser = subparsers.add_parser("facets", help="列出可用的过滤值")
    _add_common(facets_parser)

    search_parser = subparsers.add_parser("search", help="混合检索经验与知识")
    search_parser.add_argument("query", help="查询文本")
    search_parser.add_argument("--limit", type=int, default=5, help="返回记录数，1..20")
    search_parser.add_argument("--challenge", default=None, help="Web/Pwn/Re/...")
    search_parser.add_argument("--source-type", default=None, choices=["exp", "knowledge"])
    search_parser.add_argument(
        "--kind", default=None, choices=["record", "access", "fail", "section"]
    )
    search_parser.add_argument("--status", default=None, choices=["solved", "partial"])
    search_parser.add_argument(
        "--failures",
        action="store_true",
        help="只查失败证据（等价于 kind=fail，但跳过三态阈值判定）",
    )
    _add_common(search_parser)

    get_parser = subparsers.add_parser("get", help="按 id 或精确题名取完整记录")
    target = get_parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--id", dest="record_id", default=None, help="record_id")
    target.add_argument("--name", default=None, help="精确题名")
    get_parser.add_argument("--challenge", default=None, help="配合 --name 缩小范围")
    _add_common(get_parser)

    check_parser = subparsers.add_parser(
        "check", help="检查索引相对语料落后多少（只报告差异，不写盘、不嵌入）"
    )
    _add_common(check_parser)

    update_parser = subparsers.add_parser(
        "update", help="增量刷新索引（真正写盘；预演请用 check）"
    )
    _add_common(update_parser)

    build_parser = subparsers.add_parser(
        "build", help="全量重建索引（仅人用，需 --yes）"
    )
    build_parser.add_argument(
        "--yes",
        action="store_true",
        help="确认全量重建：会重新嵌入全部 chunk，耗时数十分钟",
    )
    _add_common(build_parser)
    return parser


def _snippet(text: str, width: int = 120) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= width else flat[: width - 1] + "…"


# 警告字符串通常是 ``path[:line]: message``；解析出位置前缀，只给它上色。
_WARNING_LOC_RE = re.compile(r"^(?P<loc>[^\s:]+?(?::\d+)?):(?P<rest>\s.*)$")
_QUOTED_RE = re.compile(r"'[^']*'")


def _console(console: term.Console | None) -> term.Console:
    """打印机允许脱离 ``main`` 直呼，缺省时按 stdout 自动判断。"""

    return term.make_console(sys.stdout) if console is None else console


def _paint_quoted(text: str, console: term.Console) -> str:
    """把消息里成对的单引号内容（如 title 与 H1）提亮，方便对比差异。"""

    return _QUOTED_RE.sub(lambda match: console.paint(match.group(0), "accent"), text)


def _print_warnings(
    warnings: Sequence[str], console: term.Console, marker: str = "!"
) -> None:
    """``!`` 只染标记，位置压暗，正文默认色；无位置前缀的整行才用警告色。"""

    for warning in warnings:
        match = _WARNING_LOC_RE.match(warning)
        if match:
            console.write_line(
                f"{console.paint(marker, 'warn')} "
                f"{console.paint(match.group('loc'), 'path')}:"
                f"{_paint_quoted(match.group('rest'), console)}"
            )
        else:
            console.write_line(
                f"{console.paint(marker, 'warn')} {console.paint(warning, 'warn')}"
            )


def _diff(console: term.Console, symbol: str, value: int, token: str) -> str:
    """``+N ~N -N =N``：零值统一暗色，真实变化才成为视觉重点。"""

    return console.paint_count(symbol, value, token)


def _print_status(payload: dict[str, Any], console: term.Console | None = None) -> None:
    console = _console(console)
    index = payload["index"]
    if not index.get("exists"):
        console.write_line(console.paint("索引不可用", "error"))
        _print_warnings(payload["warnings"], console, marker="-")
        return
    console.write_line(
        f"{console.paint('索引 ok', 'ok')}  "
        f"{console.paint('records', 'label')}={console.paint(str(index['record_count']), 'number')} "
        f"{console.paint('chunks', 'label')}={console.paint(str(index['chunk_count']), 'number')} "
        f"{console.paint('created', 'label')}={console.paint(index['created_at'], 'muted')}"
    )
    console.write_line(
        f"  {console.paint('目录', 'label')} {console.paint(index['index_dir'], 'path')}"
    )
    console.write_line(
        f"  {console.paint('模型', 'label')} {console.paint(index['embedding']['model'], 'title')} "
        f"{console.paint('dim', 'label')}={console.paint(str(index['embedding']['dim']), 'number')} "
        f"{console.paint('present', 'label')}="
        f"{console.paint(str(payload['model']['present']), 'ok' if payload['model']['present'] else 'error')}"
    )
    if index.get("fts"):
        console.write_line(
            f"  {console.paint('FTS', 'label')}  {console.paint(index['fts']['index_name'], 'title')} "
            f"{console.paint('tokenizer', 'label')}={console.paint(index['fts']['tokenizer'], 'muted')}"
        )
    freshness = payload["freshness"]
    state = "已过期" if freshness["stale"] else "新鲜"
    console.write_line(
        f"  {console.paint('语料', 'label')} "
        f"{console.paint(state, 'warn' if freshness['stale'] else 'ok')}"
    )
    for reason in freshness["reasons"]:
        console.write_line(
            f"    {console.paint('-', 'muted')} {console.paint(reason, 'muted')}"
        )


def _print_facets(payload: dict[str, Any], console: term.Console | None = None) -> None:
    console = _console(console)
    console.write_line(
        f"{console.paint('records', 'label')}={console.paint(str(payload['record_count']), 'number')} "
        f"{console.paint('chunks', 'label')}={console.paint(str(payload['chunk_count']), 'number')}"
    )

    def group(name: str, items: Sequence[dict[str, Any]]) -> str:
        pairs = ", ".join(
            f"{item['value'] or console.paint('(空)', 'muted')} "
            f"{console.paint(str(item['count']), 'muted')}"
            for item in items
        )
        return f"{console.paint(name + ':', 'label')} {pairs}"

    console.write_line(group("challenges", payload["challenges"]))
    console.write_line(group("statuses", payload["statuses"]))
    console.write_line(group("kinds", payload["kinds"]))


def _print_search(payload: dict[str, Any], console: term.Console | None = None) -> None:
    console = _console(console)
    if "state" in payload:
        state = payload["state"]
        state_token = {
            "grounded": "grounded",
            "insufficient_evidence": "insufficient",
            "no_answer": "no_answer",
        }.get(state, "muted")
        header = (
            f"{console.paint(payload['mode'], 'label')} "
            f"{console.paint('state', 'label')}="
            f"{console.paint(state, state_token)}"
        )
    else:
        header = console.paint(payload["mode"], "label")
    console.write_line(
        f"{header}  {console.paint('count', 'label')}="
        f"{console.paint(str(payload['count']), 'number')}"
    )
    for number, record in enumerate(payload["records"], start=1):
        confidence = record.get("confidence")
        confidence_text = (
            f" {console.paint('conf', 'label')}={console.paint(f'{confidence:.4f}', 'muted')}"
            if confidence is not None
            else ""
        )
        label = f"[{record['source_type']}/{record['challenge']}]"
        location = f"{record['source_path']}:{record['source_line']}"
        console.write_line(
            f"{console.paint(f'{number}.', 'accent')} {console.paint(record['name'], 'title')} "
            f"{console.paint(label, 'path')}{confidence_text}"
        )
        console.write_line(f"   {console.paint(location, 'path')}")
        if "attempts" in record:
            for attempt in record["attempts"]:
                console.write_line(
                    f"   {console.paint('-', 'muted')} {_snippet(attempt['content'])}"
                )
        else:
            for chunk in record["chunks"]:
                kind_token = "warn" if chunk["kind"] == "fail" else "accent"
                mark = console.paint(f"[{chunk['kind']}]", kind_token)
                console.write_line(
                    f"   {console.paint('-', 'muted')} {mark} {_snippet(chunk['content'])}"
                )
    _print_warnings(payload["warnings"], console)


def _print_record(payload: dict[str, Any], console: term.Console | None = None) -> None:
    console = _console(console)
    if not payload.get("found"):
        _print_warnings(payload["warnings"], console)
        for candidate in payload.get("candidates", []):
            console.write_line(
                f"  {console.paint(candidate['record_id'], 'muted')}  "
                f"{console.paint(candidate['name'], 'title')}"
            )
        return
    record = payload["record"]
    status = record["status"]
    status_token = {"solved": "ok", "partial": "warn"}.get(status, "muted")
    label = f"[{record['source_type']}/{record['challenge']}]"
    location = f"{record['source_path']}:{record['source_line']}"
    record_id = f"({record['record_id']})"
    console.write_line(
        f"{console.paint(record['name'], 'title')} "
        f"{console.paint(record_id, 'muted')} "
        f"{console.paint(label, 'path')} "
        f"{console.paint(status or '-', status_token)}"
    )
    console.write_line(console.paint(location, "path"))
    if record["technique"]:
        console.write_line(f"{console.paint('technique', 'label')}: {record['technique']}")
    for chunk in record["chunks"]:
        kind_token = "warn" if chunk["kind"] == "fail" else "accent"
        mark = console.paint(f"[{chunk['kind']}]", kind_token)
        console.write_line(
            f"{console.paint('-', 'muted')} {mark} {_snippet(chunk['content'], 160)}"
        )


def _print_check(payload: dict[str, Any], console: term.Console | None = None) -> None:
    console = _console(console)
    if not payload["changed"]:
        console.write_line(console.paint("索引已是最新（无差异）", "ok"))
        _print_warnings(payload["warnings"], console)
        return
    console.write_line(
        f"{console.paint('存在待更新差异', 'accent')}  "
        f"{console.paint('records', 'label')} {console.paint(str(payload['record_count']), 'number')} "
        f"{console.paint('chunks', 'label')} {console.paint(str(payload['chunk_count']), 'number')}"
    )
    console.write_line(
        f"{console.paint('records', 'label')} "
        f"{_diff(console, '+', payload['added_records'], 'added')} "
        f"{_diff(console, '~', payload['updated_records'], 'updated')} "
        f"{_diff(console, '-', payload['deleted_records'], 'deleted')} "
        f"{_diff(console, '=', payload['unchanged_records'], 'unchanged')}"
    )
    pending = payload["pending_embed_chunks"]
    console.write_line(
        f"{console.paint('chunks', 'label')} "
        f"{_diff(console, '+', payload['added_chunks'], 'added')} "
        f"{_diff(console, '~', payload['updated_chunks'], 'updated')} "
        f"{_diff(console, '-', payload['deleted_chunks'], 'deleted')} "
        f"{_diff(console, '=', payload['unchanged_chunks'], 'unchanged')} "
        f"{console.paint('待嵌入', 'label')}="
        f"{console.paint(str(pending), 'updated' if pending else 'unchanged')} "
        f"{console.paint('可复用', 'label')}="
        f"{console.paint(str(payload['reused_chunks']), 'unchanged')}"
    )
    _print_warnings(payload["warnings"], console)


def _print_update(payload: dict[str, Any], console: term.Console | None = None) -> None:
    console = _console(console)
    console.write_line(
        f"{console.paint('changed', 'label')}="
        f"{console.paint(str(payload['changed']), 'warn' if payload['changed'] else 'muted')} "
        f"{console.paint('promoted', 'label')}="
        f"{console.paint(str(payload['promoted']), 'ok' if payload['promoted'] else 'muted')}"
    )
    console.write_line(
        f"{console.paint('records', 'label')} {console.paint(str(payload['record_count']), 'number')} "
        f"{console.paint('chunks', 'label')} {console.paint(str(payload['chunk_count']), 'number')} | "
        f"{_diff(console, '+', payload['added_records'], 'added')} "
        f"{_diff(console, '~', payload['updated_records'], 'updated')} "
        f"{_diff(console, '-', payload['deleted_records'], 'deleted')} "
        f"{_diff(console, '=', payload['unchanged_records'], 'unchanged')}"
    )
    embedded = payload["embedded_chunks"]
    console.write_line(
        f"{console.paint('chunks', 'label')} "
        f"{_diff(console, '+', payload['added_chunks'], 'added')} "
        f"{_diff(console, '~', payload['updated_chunks'], 'updated')} "
        f"{_diff(console, '-', payload['deleted_chunks'], 'deleted')} "
        f"{_diff(console, '=', payload['unchanged_chunks'], 'unchanged')} "
        f"{console.paint('embedded', 'label')}="
        f"{console.paint(str(embedded), 'updated' if embedded else 'unchanged')} "
        f"{console.paint('reused', 'label')}="
        f"{console.paint(str(payload['reused_chunks']), 'unchanged')}"
    )
    _print_warnings(payload["warnings"], console)


def _print_build(payload: dict[str, Any], console: term.Console | None = None) -> None:
    console = _console(console)
    console.write_line(
        f"{console.paint('重建完成', 'ok')} "
        f"{console.paint('records', 'label')}={console.paint(str(payload['record_count']), 'number')} "
        f"{console.paint('chunks', 'label')}={console.paint(str(payload['chunk_count']), 'number')}"
    )
    console.write_line(f"  {console.paint(payload['index_dir'], 'path')}")
    _print_warnings(payload["warnings"], console)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    term.reconfigure_utf8(sys.stdout, sys.stderr)
    configure_logging()

    # 着色只看输出流是不是终端：--json 时显式关闭，管道/重定向天然无色。
    console = term.make_console(sys.stdout, enabled=False if args.json else None)
    err_console = term.make_console(sys.stderr, enabled=False if args.json else None)

    try:
        if args.command == "status":
            payload = status(config=_config(args))
            printer = _print_status
        elif args.command == "facets":
            payload = facets(config=_config(args))
            printer = _print_facets
        elif args.command == "search":
            payload = search(
                args.query,
                limit=args.limit,
                challenge=args.challenge,
                source_type=args.source_type,
                kind=args.kind,
                status=args.status,
                failures=args.failures,
                config=_config(args),
            )
            printer = _print_search
        elif args.command == "get":
            payload = get_record(
                args.record_id,
                name=args.name,
                challenge=args.challenge,
                config=_config(args),
            )
            printer = _print_record
        elif args.command == "check":
            payload = check(config=_config(args))
            printer = _print_check
        elif args.command == "update":
            if not args.json:
                err_console.write_line(
                    err_console.paint(
                        "增量更新开始（写盘在最后的 promote 阶段）；"
                        "首次/大版本更新可能需要数十分钟，进度见 rag/log/rag.log",
                        "muted",
                    ),
                    flush=True,
                )
            payload = update(config=_config(args))
            printer = _print_update
        else:
            if not args.yes:
                parser.error("build 会全量重建索引，请加 --yes 确认")
            payload = _build(config=_config(args))
            printer = _print_build
    except RagApiError as exc:
        if args.json:
            print(json.dumps(exc.to_dict(), ensure_ascii=False, indent=2))
        else:
            err_console.write_line(
                f"{err_console.paint(f'错误[{exc.code}]', 'error')} "
                f"{err_console.paint(str(exc), 'error')}"
            )
        return 1
    except FileNotFoundError as exc:
        err_console.write_line(f"{err_console.paint('错误', 'error')}: {exc}")
        return 1

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        printer(payload, console)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
