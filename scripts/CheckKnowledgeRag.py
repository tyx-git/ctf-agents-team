#!/usr/bin/env python3
"""按 RAG 的真实解析规则检查 knowledge 文档格式。

判定"最近新增"：
- 最近 ``--commits`` 个提交里新增（A）且当前仍存在的 ``knowledge/*.md``；
- 工作区中已修改、已暂存或未跟踪的 ``knowledge/*.md``。

错误（退出码 1）完全以 ``rag/src/sources/knowledge.py`` 为准：
frontmatter 必须能 YAML 解析成 mapping；``title``/``load_when`` 为非空字符串；
``categories``/``topics``/``signals`` 为**非空字符串**数组（空串、数字、布尔、
mapping 都是错，例如写成 ``- 出现 /memfd: 路径`` 会被解析成 dict）。
页面加载时还会检查 ``record_id`` 唯一，本脚本同样检查标题重复。

警告只作提示：BOM、重复的 frontmatter 键、代码围栏未闭合、围栏外 H1 数量、
frontmatter 键序、categories 与文件名前缀不一致。

用法（仓库根目录，任意 cwd 均可）：
    python scripts/CheckKnowledgeRag.py                 # 最近 5 个提交 + 工作区
    python scripts/CheckKnowledgeRag.py --commits 6
    python scripts/CheckKnowledgeRag.py --all           # 全部 knowledge/*.md
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAG_SRC = ROOT / "rag" / "src"
sys.path.insert(0, str(RAG_SRC))

from sources.knowledge import KnowledgeLoadError, _parse_doc  # noqa: E402

KNOWN_KEYS = ["title", "categories", "topics", "signals", "load_when"]
KEY_RE = re.compile(r"^([A-Za-z_][\w-]*):", re.M)
STEM_CATEGORY = re.compile(r"^([a-z]+)-")
FENCE_RE = re.compile(r"^\s*(```+|~~~+)")
H1_RE = re.compile(r"^#\s+")


def git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=ROOT, check=True, capture_output=True, text=True
    )
    return result.stdout


def recent_paths(commits: int) -> list[pathlib.Path]:
    """最近若干提交新增的文件 + 工作区变更，限定当前仍存在的 knowledge/*.md。"""

    out = git("log", f"-{commits}", "--diff-filter=A", "--name-only", "--pretty=format:")
    paths = {line.strip() for line in out.splitlines() if line.strip()}

    status = git("status", "--porcelain", "--", "knowledge")
    for line in status.splitlines():
        if line[:2] in ("??", " M", "M ", "A ", "AM") and line[3:].strip().endswith(".md"):
            paths.add(line[3:].strip())

    files = [ROOT / p for p in sorted(paths)]
    return [p for p in files if p.exists() and p.parent == ROOT / "knowledge"]


def all_paths() -> list[pathlib.Path]:
    return sorted((ROOT / "knowledge").glob("*.md"))


def duplicate_keys(frontmatter: str) -> list[str]:
    """frontmatter 顶层 mapping 里重复出现的键（PyYAML 默认静默取后者）。"""

    import yaml

    node = yaml.compose(frontmatter)
    if not isinstance(node, yaml.MappingNode):
        return []
    seen: set[str] = set()
    duplicates: list[str] = []
    for key_node, _ in node.value:
        key = getattr(key_node, "value", "")
        if key in seen and key not in duplicates:
            duplicates.append(key)
        seen.add(key)
    return duplicates


def check_file(path: pathlib.Path, titles: dict[str, str]) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    rel = path.relative_to(ROOT).as_posix()

    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        warnings.append(f"{rel}: 文件含 UTF-8 BOM")
    try:
        text = raw.decode("utf-8").lstrip("\ufeff")
    except UnicodeDecodeError as exc:
        return [f"{rel}: 不是合法 UTF-8：{exc}"], warnings

    # 1) RAG 解析器：唯一权威判定
    try:
        doc, doc_warnings = _parse_doc(text, path, ROOT / "knowledge")
    except KnowledgeLoadError as exc:
        return [str(exc)], warnings
    warnings.extend(doc_warnings)

    # 2) 结构提示
    lines = text.splitlines()
    fence = 0
    in_fence = False
    h1_count = 0
    for line in lines:
        if FENCE_RE.match(line):
            fence += 1
            in_fence = not in_fence
            continue
        if not in_fence and H1_RE.match(line):
            h1_count += 1
    if fence % 2:
        warnings.append(f"{rel}: 代码围栏数为奇数（{fence}），可能有未闭合代码块")
    if h1_count != 1:
        warnings.append(f"{rel}: 围栏外 H1 数量为 {h1_count}，期望 1")

    fm_end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if fm_end is not None:
        frontmatter = "\n".join(lines[1:fm_end])
        keys = KEY_RE.findall(frontmatter)
        if keys != KNOWN_KEYS:
            warnings.append(f"{rel}: frontmatter 键序 {keys}，期望 {KNOWN_KEYS}")
        for key in duplicate_keys(frontmatter):
            warnings.append(f"{rel}: frontmatter 键 {key!r} 重复，YAML 只会保留最后一个")

    stem_category = STEM_CATEGORY.match(path.stem)
    if stem_category and doc.categories and stem_category.group(1) != doc.categories[0]:
        warnings.append(
            f"{rel}: categories[0]={doc.categories[0]!r} 与文件名前缀 "
            f"{stem_category.group(1)!r} 不一致"
        )

    previous = titles.get(doc.title)
    if previous is not None:
        errors.append(f"{rel}: 标题与 {previous} 重复：{doc.title!r}")
    else:
        titles[doc.title] = rel

    return errors, warnings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--all", action="store_true", help="检查全部 knowledge/*.md")
    parser.add_argument("--commits", type=int, default=5, help="最近提交数（默认 5）")
    args = parser.parse_args()

    if args.all:
        paths = all_paths()
        scope = "全部"
    else:
        paths = recent_paths(args.commits)
        scope = f"最近 {args.commits} 个提交新增（现存）+ 工作区变更"

    all_errors: list[str] = []
    all_warnings: list[str] = []
    titles: dict[str, str] = {}
    for path in paths:
        errors, warnings = check_file(path, titles)
        all_errors.extend(errors)
        all_warnings.extend(warnings)

    print(f"范围：{scope}，共 {len(paths)} 篇")
    for line in all_errors:
        print(f"[ERROR] {line}")
    for line in all_warnings:
        print(f"[warn ] {line}")
    print(f"\n汇总：检查 {len(paths)} 篇，错误 {len(all_errors)}，警告 {len(all_warnings)}")
    return 0 if not all_errors else 1


if __name__ == "__main__":
    sys.exit(main())
