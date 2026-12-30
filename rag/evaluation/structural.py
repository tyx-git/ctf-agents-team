"""结构性评测：不依赖 embedding 或索引，直接检查切块结果。

这里刻意不复用 ``chunking.knowledge`` 的私有标题扫描：评测需要独立
判断生产切块有没有漏章节，而不是重复生产代码的同一个假设。
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import term
from chunking import chunk_records
from chunking.knowledge import MAX_TOKENS
from contracts import Chunk, KnowledgeDoc
from log import configure_logging, get_logger
from sources.exp import load_exp_records
from sources.knowledge import load_knowledge_docs

logger = get_logger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EXP_DIR = REPO_ROOT / "exp"
DEFAULT_KNOWLEDGE_DIR = REPO_ROOT / "knowledge"

_FENCE_RE = re.compile(r"^(```+|~~~+)")
_H1_RE = re.compile(r"^#\s+(.*?)\s*$")
_H2_RE = re.compile(r"^##\s+(.*?)\s*$")


def _percentile(values: list[int], ratio: float) -> int:
    """最近秩百分位；空列表返回 0。"""

    if not values:
        return 0
    ordered = sorted(values)
    index = max(0, math.ceil(ratio * len(ordered)) - 1)
    return ordered[index]


def _h2_sections(doc: KnowledgeDoc) -> list[tuple[int, int]]:
    """返回 [(H2 行号, 下一 H2 行号或 EOF)]，跳过 fenced code。"""

    lines = doc.body.splitlines(keepends=True)
    starts: list[int] = []
    fence: str | None = None
    fence_length = 0

    for index, line in enumerate(lines):
        stripped = line.lstrip()
        fence_match = _FENCE_RE.match(stripped)

        if fence is not None:
            if (
                fence_match
                and fence_match.group(1)[0] == fence
                and len(fence_match.group(1)) >= fence_length
            ):
                fence = None
            continue
        if fence_match:
            fence = fence_match.group(1)[0]
            fence_length = len(fence_match.group(1))
            continue
        if _H2_RE.match(line):
            starts.append(doc.body_start_line + index)

    end_of_body = doc.body_start_line + len(lines)
    return [
        (start, starts[index + 1] if index + 1 < len(starts) else end_of_body)
        for index, start in enumerate(starts)
    ]


def _source_lines(
    chunks: Sequence[Chunk],
    source_type: str,
    root: Path,
) -> tuple[int, int, list[str]]:
    """统计行号越界与缺失源文件；返回 (越界数, 缺失数, 样本)。"""

    cache: dict[str, int] = {}
    out_of_range: list[str] = []
    missing: list[str] = []

    for chunk in chunks:
        if chunk.source_type != source_type:
            continue
        path = root / chunk.source_path
        if chunk.source_path not in cache:
            try:
                cache[chunk.source_path] = len(
                    path.read_text(encoding="utf-8").splitlines()
                )
            except OSError:
                cache[chunk.source_path] = -1
        line_count = cache[chunk.source_path]
        if line_count < 0:
            missing.append(chunk.source_path)
            continue
        if not 1 <= chunk.source_line <= line_count:
            out_of_range.append(chunk.chunk_id)

    return len(out_of_range), len(set(missing)), (out_of_range + sorted(set(missing)))[:5]


def _chunk_stats(chunks: Sequence[Chunk], root: Path) -> dict[str, Any]:
    """统一的块级指标；源文件以 ``root`` 为基准。"""

    tokens = [chunk.token_count for chunk in chunks]
    over_max = [chunk for chunk in chunks if chunk.token_count > MAX_TOKENS]
    over_max_code = [
        chunk
        for chunk in over_max
        if "```" in chunk.content or "~~~" in chunk.content
    ]
    out_of_range, missing, samples = _source_lines(chunks, "exp", root)
    out_of_range_k, missing_k, samples_k = _source_lines(
        chunks, "knowledge", root
    )

    return {
        "total": len(chunks),
        "unique_ids": len({chunk.chunk_id for chunk in chunks}),
        "empty": sum(1 for chunk in chunks if not chunk.content.strip()),
        "by_kind": dict(Counter(chunk.kind for chunk in chunks)),
        "by_source_type": dict(Counter(chunk.source_type for chunk in chunks)),
        "token_p50": _percentile(tokens, 0.50),
        "token_p95": _percentile(tokens, 0.95),
        "token_max": max(tokens, default=0),
        "over_max": len(over_max),
        "over_max_code": len(over_max_code),
        "over_max_other": len(over_max) - len(over_max_code),
        "source_line_out_of_range": out_of_range + out_of_range_k,
        "missing_source_files": missing + missing_k,
        "bad_source_samples": samples + samples_k,
    }


def collect_stats(exp_dir: Path, knowledge_dir: Path) -> dict[str, Any]:
    """解析两条链路并返回 JSON 可序列化的结构指标。"""

    exp_records, exp_warnings = load_exp_records(exp_dir)
    docs, knowledge_warnings = load_knowledge_docs(knowledge_dir)
    chunks = chunk_records([*exp_records, *docs])
    logger.info(
        "event=evaluation.structural.dataset exp_records=%d knowledge_docs=%d chunks=%d "
        "exp_warnings=%d knowledge_warnings=%d",
        len(exp_records),
        len(docs),
        len(chunks),
        len(exp_warnings),
        len(knowledge_warnings),
    )

    exp_chunks = [chunk for chunk in chunks if chunk.source_type == "exp"]
    knowledge_chunks = [
        chunk for chunk in chunks if chunk.source_type == "knowledge"
    ]
    chunks_by_record: dict[str, list[Chunk]] = {}
    for chunk in knowledge_chunks:
        chunks_by_record.setdefault(chunk.record_id, []).append(chunk)

    h2_total = 0
    h2_uncovered: list[str] = []
    no_h2 = 0
    prefix_docs = 0
    prefix_chars = 0

    for doc in docs:
        sections = _h2_sections(doc)
        if not sections:
            no_h2 += 1
        h2_total += len(sections)
        doc_chunks = chunks_by_record.get(doc.record_id, [])
        for start, end in sections:
            if not any(start <= chunk.source_line < end for chunk in doc_chunks):
                h2_uncovered.append(f"{doc.source_path}:{start}")

        lines = doc.body.splitlines(keepends=True)
        first_h2_index = (
            sections[0][0] - doc.body_start_line if sections else len(lines)
        )
        prefix_lines = lines[:first_h2_index]
        h1_index = next(
            (
                index
                for index, line in enumerate(prefix_lines)
                if _H1_RE.match(line)
            ),
            None,
        )
        prefix = "".join(
            prefix_lines[h1_index + 1 :] if h1_index is not None else prefix_lines
        )
        if prefix.strip():
            prefix_docs += 1
            prefix_chars += len(prefix)

    return {
        "exp": {
            "records": len(exp_records),
            "chunks": len(exp_chunks),
            "by_kind": dict(Counter(chunk.kind for chunk in exp_chunks)),
            "warnings": exp_warnings,
        },
        "knowledge": {
            "docs": len(docs),
            "chunks": len(knowledge_chunks),
            "no_h2": no_h2,
            "warnings": knowledge_warnings,
        },
        "chunks": _chunk_stats(chunks, Path(exp_dir).resolve().parent),
        "sections": {
            "h2_total": h2_total,
            "h2_uncovered": len(h2_uncovered),
            "h2_uncovered_samples": h2_uncovered[:5],
            "prefix_docs": prefix_docs,
            "prefix_chars": prefix_chars,
        },
    }


def _print_summary(stats: dict[str, Any], console: term.Console | None = None) -> None:
    """人读摘要，完整数据用 --json。"""

    console = term.make_console(sys.stdout) if console is None else console
    exp = stats["exp"]
    knowledge = stats["knowledge"]
    chunks = stats["chunks"]
    sections = stats["sections"]

    def kv(label: str, value: object, token: str = "number") -> str:
        return f"{console.paint(label, 'label')}={console.paint(str(value), token)}"

    def num(value: object, token: str = "number") -> str:
        return console.paint(str(value), token)

    def count_token(value: object) -> str:
        return "error" if value else "number"

    def warn_token(value: object) -> str:
        return "warn" if value else "number"

    console.write_line(
        f"{console.paint('exp', 'label')}: "
        f"{num(exp['records'])} records, {num(exp['chunks'])} chunks "
        f"({exp['by_kind']}); "
        f"{kv('warnings', len(exp['warnings']), warn_token(exp['warnings']))}"
    )
    console.write_line(
        f"{console.paint('knowledge', 'label')}: "
        f"{num(knowledge['docs'])} docs, {num(knowledge['chunks'])} chunks; "
        f"{kv('no_h2', knowledge['no_h2'], count_token(knowledge['no_h2']))}; "
        f"{kv('warnings', len(knowledge['warnings']), warn_token(knowledge['warnings']))}"
    )
    console.write_line(
        f"{console.paint('chunks', 'label')}: {kv('total', chunks['total'])} "
        f"{kv('unique', chunks['unique_ids'])} "
        f"{kv('empty', chunks['empty'], count_token(chunks['empty']))} "
        f"{kv('p50', chunks['token_p50'])} {kv('p95', chunks['token_p95'])} "
        f"{kv('max', chunks['token_max'])} "
        f"{kv('over_max', chunks['over_max'], count_token(chunks['over_max']))} "
        f"({kv('code', chunks['over_max_code'])})"
    )
    console.write_line(
        f"{console.paint('sections', 'label')}: {kv('h2', sections['h2_total'])} "
        f"{kv('uncovered', sections['h2_uncovered'], count_token(sections['h2_uncovered']))} "
        f"{kv('prefix_docs', sections['prefix_docs'])} "
        f"{kv('prefix_chars', sections['prefix_chars'])}"
    )
    console.write_line(
        f"{console.paint('provenance', 'label')}: "
        f"{kv('out_of_range', chunks['source_line_out_of_range'], count_token(chunks['source_line_out_of_range']))} "
        f"{kv('missing_files', chunks['missing_source_files'], count_token(chunks['missing_source_files']))}"
    )


def main(argv: list[str] | None = None) -> int:
    """CLI 入口；默认读取仓库根目录下的 exp/ 与 knowledge/。"""

    parser = argparse.ArgumentParser(description="CTF RAG 结构性评测")
    parser.add_argument("--exp", type=Path, default=DEFAULT_EXP_DIR)
    parser.add_argument("--knowledge", type=Path, default=DEFAULT_KNOWLEDGE_DIR)
    parser.add_argument("--json", action="store_true", help="输出完整 JSON")
    args = parser.parse_args(argv)

    # 结构评测不依赖模型，但一样按“日志始终开启”写在 rag/log/rag.log。
    configure_logging()
    stats = collect_stats(args.exp, args.knowledge)
    if args.json:
        print(json.dumps(stats, ensure_ascii=False, indent=2))
    else:
        _print_summary(stats, term.make_console(sys.stdout))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
