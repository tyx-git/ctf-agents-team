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
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, Sequence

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


def _print_status(payload: dict[str, Any]) -> None:
    index = payload["index"]
    if not index.get("exists"):
        print("索引不可用")
        for warning in payload["warnings"]:
            print(f"- {warning}")
        return
    print(
        f"索引 ok  records={index['record_count']} chunks={index['chunk_count']} "
        f"created={index['created_at']}"
    )
    print(f"  目录 {index['index_dir']}")
    print(
        f"  模型 {index['embedding']['model']} dim={index['embedding']['dim']} "
        f"present={payload['model']['present']}"
    )
    if index.get("fts"):
        print(
            f"  FTS  {index['fts']['index_name']} tokenizer={index['fts']['tokenizer']}"
        )
    freshness = payload["freshness"]
    print("  语料 " + ("已过期" if freshness["stale"] else "新鲜"))
    for reason in freshness["reasons"]:
        print(f"    - {reason}")


def _print_facets(payload: dict[str, Any]) -> None:
    print(f"records={payload['record_count']} chunks={payload['chunk_count']}")
    print("challenges: " + ", ".join(
        f"{item['value']} {item['count']}" for item in payload["challenges"]
    ))
    print("statuses: " + ", ".join(
        f"{item['value'] or '(空)'} {item['count']}" for item in payload["statuses"]
    ))
    print("kinds: " + ", ".join(
        f"{item['value']} {item['count']}" for item in payload["kinds"]
    ))


def _print_search(payload: dict[str, Any]) -> None:
    header = f"{payload['mode']} state={payload['state']}" if "state" in payload else payload["mode"]
    print(f"{header}  count={payload['count']}")
    for number, record in enumerate(payload["records"], start=1):
        confidence = record.get("confidence")
        confidence_text = f" conf={confidence:.4f}" if confidence is not None else ""
        print(
            f"{number}. {record['name']} [{record['source_type']}/{record['challenge']}]"
            f"{confidence_text}"
        )
        print(f"   {record['source_path']}:{record['source_line']}")
        if "attempts" in record:
            for attempt in record["attempts"]:
                print(f"   - {_snippet(attempt['content'])}")
        else:
            for chunk in record["chunks"]:
                print(f"   - [{chunk['kind']}] {_snippet(chunk['content'])}")
    for warning in payload["warnings"]:
        print(f"! {warning}")


def _print_record(payload: dict[str, Any]) -> None:
    if not payload.get("found"):
        for warning in payload["warnings"]:
            print(f"! {warning}")
        for candidate in payload.get("candidates", []):
            print(f"  {candidate['record_id']}  {candidate['name']}")
        return
    record = payload["record"]
    print(
        f"{record['name']} ({record['record_id']}) "
        f"[{record['source_type']}/{record['challenge']}] {record['status'] or '-'}"
    )
    print(f"{record['source_path']}:{record['source_line']}")
    if record["technique"]:
        print(f"technique: {record['technique']}")
    for chunk in record["chunks"]:
        print(f"- [{chunk['kind']}] {_snippet(chunk['content'], 160)}")


def _print_check(payload: dict[str, Any]) -> None:
    if not payload["changed"]:
        print("索引已是最新（无差异）")
        for warning in payload["warnings"]:
            print(f"! {warning}")
        return
    print(
        f"存在待更新差异  records {payload['record_count']} chunks {payload['chunk_count']}"
    )
    print(
        f"records +{payload['added_records']} ~{payload['updated_records']} "
        f"-{payload['deleted_records']} ={payload['unchanged_records']}"
    )
    print(
        f"chunks +{payload['added_chunks']} ~{payload['updated_chunks']} "
        f"-{payload['deleted_chunks']} ={payload['unchanged_chunks']} "
        f"待嵌入={payload['pending_embed_chunks']} 可复用={payload['reused_chunks']}"
    )
    for warning in payload["warnings"]:
        print(f"! {warning}")


def _print_update(payload: dict[str, Any]) -> None:
    print(f"changed={payload['changed']} promoted={payload['promoted']}")
    print(
        f"records {payload['record_count']} chunks {payload['chunk_count']} | "
        f"+{payload['added_records']} ~{payload['updated_records']} "
        f"-{payload['deleted_records']} ={payload['unchanged_records']}"
    )
    print(
        f"chunks +{payload['added_chunks']} ~{payload['updated_chunks']} "
        f"-{payload['deleted_chunks']} ={payload['unchanged_chunks']} "
        f"embedded={payload['embedded_chunks']} reused={payload['reused_chunks']}"
    )
    for warning in payload["warnings"]:
        print(f"! {warning}")


def _print_build(payload: dict[str, Any]) -> None:
    print(f"重建完成 records={payload['record_count']} chunks={payload['chunk_count']}")
    print(f"  {payload['index_dir']}")
    for warning in payload["warnings"]:
        print(f"! {warning}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    configure_logging()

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
                print(
                    "增量更新开始（写盘在最后的 promote 阶段）；"
                    "首次/大版本更新可能需要数十分钟，进度见 rag/log/rag.log",
                    file=sys.stderr,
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
            print(f"错误[{exc.code}] {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        printer(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
