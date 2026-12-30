#!/usr/bin/env python3
"""检查 knowledge/index.json 与 knowledge/*.md 是否一致。

判定完全以 RAG 的解析结果为准（``rag/src/sources/knowledge.py::_parse_doc``）：
索引里每一项的 ``title``/``categories``/``topics``/``signals``/``load_when``
必须与对应 Markdown 的 frontmatter 逐字段相等，且目录索引与文件双向覆盖。

错误（退出码 1）：
- index.json 不是 JSON 数组，或条目键不是恰好六个；
- ``file`` 重复、指向不存在的 Markdown，或有 Markdown 未被索引；
- ``title``/``load_when`` 不是非空字符串，``categories``/``topics``/``signals``
  不是非空字符串数组（例如 YAML 里未加引号的 ``- 文本: 文本`` 会被解析成 mapping）；
- 索引元数据与 frontmatter 不一致；
- 索引没有按 ``file`` 升序排列。

用法（任意 cwd）：
    python scripts/CheckKnowledgeIndex.py          # 只校验
    python scripts/CheckKnowledgeIndex.py --write  # 按 frontmatter 重写索引
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KNOWLEDGE = ROOT / "knowledge"
INDEX_PATH = KNOWLEDGE / "index.json"
RAG_SRC = ROOT / "rag" / "src"
sys.path.insert(0, str(RAG_SRC))

from sources.knowledge import KnowledgeLoadError, _parse_doc  # noqa: E402

KEYS = ("file", "title", "categories", "topics", "signals", "load_when")
LIST_KEYS = ("categories", "topics", "signals")


def _nonempty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _nonempty_str_list(value: object) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(_nonempty_str(item) for item in value)
    )


def _entry_from_doc(doc) -> dict:
    """把解析出的文档转成索引条目；字段顺序固定，便于 diff。"""

    return {
        "file": pathlib.PurePosixPath(doc.source_path).name,
        "title": doc.title,
        "categories": list(doc.categories),
        "topics": list(doc.topics),
        "signals": list(doc.signals),
        "load_when": doc.load_when,
    }


def _parse_all() -> tuple[dict[str, dict], list[str]]:
    """解析全部 Markdown，返回 file -> 条目 与错误列表。"""

    entries: dict[str, dict] = {}
    errors: list[str] = []
    for path in sorted(KNOWLEDGE.glob("*.md")):
        try:
            doc, _ = _parse_doc(
                path.read_text(encoding="utf-8"), path, KNOWLEDGE
            )
        except (KnowledgeLoadError, UnicodeDecodeError) as exc:
            errors.append(str(exc))
            continue
        entries[path.name] = _entry_from_doc(doc)
    return entries, errors


def _check_index(raw: object, parsed: dict[str, dict]) -> list[str]:
    """校验现有索引；parsed 是磁盘上 Markdown 的真实元数据。"""

    if not isinstance(raw, list):
        return ["knowledge/index.json 必须是 JSON 数组"]

    errors: list[str] = []
    seen: set[str] = set()
    files: list[str] = []

    for i, item in enumerate(raw):
        where = f"index[{i}]"
        if not isinstance(item, dict):
            errors.append(f"{where}: 不是 JSON 对象")
            continue
        missing = set(KEYS) - set(item)
        extra = set(item) - set(KEYS)
        if missing:
            errors.append(f"{where}: 缺少键 {sorted(missing)}")
        if extra:
            errors.append(f"{where}: 多余键 {sorted(extra)}")
        if missing:
            continue

        name = item["file"]
        if not _nonempty_str(name) or not name.endswith(".md"):
            errors.append(f"{where}.file: 非法文件名 {name!r}")
            continue
        files.append(name)
        if name in seen:
            errors.append(f"{where}: file 重复: {name}")
        seen.add(name)
        if name not in parsed:
            errors.append(f"{where}: file 不存在或无法解析: {name}")
            continue

        if not _nonempty_str(item["title"]):
            errors.append(f"{where}.title: 必须是非空字符串")
        if not _nonempty_str(item["load_when"]):
            errors.append(f"{where}.load_when: 必须是非空字符串")
        for key in LIST_KEYS:
            if not _nonempty_str_list(item[key]):
                errors.append(
                    f"{where}.{key}: 必须是非空字符串数组，实际 "
                    f"{json.dumps(item[key], ensure_ascii=False)[:120]}"
                )

        expected = parsed[name]
        for key in KEYS:
            if item[key] != expected[key]:
                errors.append(f"{where}.{key}: 与 frontmatter 不一致（{name}）")

    for name in sorted(set(parsed) - seen):
        errors.append(f"Markdown 未收录: {name}")
    if files != sorted(files):
        errors.append("索引没有按 file 升序排列")

    return errors


def _write(parsed: dict[str, dict]) -> None:
    """按解析结果重写索引：按 file 排序、两空格缩进、LF、结尾换行。"""

    payload = [parsed[name] for name in sorted(parsed)]
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    with open(INDEX_PATH, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--write", action="store_true", help="按 frontmatter 重写 knowledge/index.json"
    )
    args = parser.parse_args()

    parsed, parse_errors = _parse_all()
    if parse_errors:
        for line in parse_errors:
            print(f"[ERROR] {line}")
        print(f"\n汇总：解析失败 {len(parse_errors)} 篇，未写入索引")
        return 1

    if args.write:
        _write(parsed)
        print(f"已写入 knowledge/index.json：{len(parsed)} 条")
        return 0

    if not INDEX_PATH.is_file():
        print("[ERROR] 缺少 knowledge/index.json")
        return 1
    try:
        raw = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[ERROR] knowledge/index.json 不是合法 JSON: {exc}")
        return 1

    errors = _check_index(raw, parsed)
    for line in errors:
        print(f"[ERROR] {line}")
    print(
        f"\n汇总：Markdown {len(parsed)} 篇，索引 {len(raw) if isinstance(raw, list) else '?'} 条，"
        f"错误 {len(errors)}"
    )
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
