"""解析 knowledge Markdown 的 frontmatter，构造 KnowledgeDoc。

这一层只负责文件读取、frontmatter 结构校验和正文定位；H2/H3 切块不在
这里做。字段错误整批中止，并带 ``path:line`` 方便构建日志定位。
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml

from contracts import KnowledgeDoc
from ids import knowledge_record_id

REQUIRED_KEYS = frozenset(
    {"title", "categories", "topics", "signals", "load_when"}
)
KNOWN_KEYS = REQUIRED_KEYS

# 标题扫描先跳过 fenced code，避免把示例里的 # 当成真正标题。
_FENCE_RE = re.compile(r"^(```+|~~~+)")
_H1_RE = re.compile(r"^#\s+(.*?)\s*$")


class KnowledgeLoadError(ValueError):
    """knowledge Markdown 无法安全加载时抛出。"""


def load_knowledge_docs(
    knowledge_dir: str | Path,
) -> tuple[list[KnowledgeDoc], list[str]]:
    """加载 ``knowledge_dir`` 下所有 Markdown 文档。

    返回 ``(docs, warnings)``。未知 frontmatter 键、title 与 H1 不一致只
    产生 warning；frontmatter 结构错误抛出 ``KnowledgeLoadError``。
    """

    root = Path(knowledge_dir)
    if not root.exists():
        raise KnowledgeLoadError(f"{root}: knowledge directory not found")
    if not root.is_dir():
        raise KnowledgeLoadError(f"{root}: knowledge path is not a directory")

    paths = sorted(root.glob("*.md"))
    if not paths:
        return [], [f"{root}: no Markdown files"]

    docs: list[KnowledgeDoc] = []
    warnings: list[str] = []
    seen: dict[str, str] = {}

    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise KnowledgeLoadError(f"{path}: invalid utf-8") from exc
        except OSError as exc:
            raise KnowledgeLoadError(f"{path}: cannot read: {exc}") from exc

        doc, doc_warnings = _parse_doc(text, path, root)
        previous = seen.get(doc.record_id)
        if previous is not None:
            raise KnowledgeLoadError(
                f"{doc.record_id}: duplicate record id at {previous} and "
                f"{doc.source_path}"
            )
        seen[doc.record_id] = doc.source_path
        docs.append(doc)
        warnings.extend(doc_warnings)

    return docs, warnings


def _parse_doc(
    text: str, path: Path, root: Path
) -> tuple[KnowledgeDoc, list[str]]:
    """解析单篇文档；错误信息统一带文件路径和行号。"""

    text = text.lstrip("\ufeff")
    source_path = _source_path(path, root)
    lines = text.splitlines(keepends=True)
    if not lines:
        raise KnowledgeLoadError(f"{source_path}: empty file")
    if lines[0].strip() != "---":
        raise KnowledgeLoadError(
            f"{source_path}:1: missing frontmatter opening '---'"
        )

    closing = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            closing = index
            break
    if closing is None:
        raise KnowledgeLoadError(
            f"{source_path}:1: missing frontmatter closing '---'"
        )

    frontmatter = "".join(lines[1:closing])
    try:
        data = yaml.safe_load(frontmatter)
    except yaml.YAMLError as exc:
        line = _yaml_error_line(exc)
        problem = getattr(exc, "problem", str(exc))
        raise KnowledgeLoadError(
            f"{source_path}:{line}: invalid YAML: {problem}"
        ) from exc

    if not isinstance(data, dict):
        raise KnowledgeLoadError(f"{source_path}:2: frontmatter must be a mapping")

    warnings: list[str] = []
    extra = set(data) - KNOWN_KEYS
    if extra:
        warnings.append(f"{source_path}: unknown frontmatter keys: {sorted(extra)}")

    title = _require_str(data, "title", source_path)
    categories = _require_list(data, "categories", source_path)
    topics = _require_list(data, "topics", source_path)
    signals = _require_list(data, "signals", source_path)
    load_when = _require_str(data, "load_when", source_path)

    body_start_index = closing + 1
    body = "".join(lines[body_start_index:])
    body_start_line = closing + 2

    h1 = _first_h1(body)
    if h1 is not None:
        h1_index, h1_text = h1
        if h1_text != title:
            warnings.append(
                f"{source_path}:{body_start_line + h1_index}: "
                f"title {title!r} differs from H1 {h1_text!r}"
            )

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    record_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    doc = KnowledgeDoc(
        title=title,
        categories=categories,
        topics=topics,
        signals=signals,
        load_when=load_when,
        source_path=source_path,
        body=body,
        body_start_line=body_start_line,
        record_id=knowledge_record_id(source_path),
        record_hash=record_hash,
    )
    return doc, warnings


def _first_h1(body: str) -> tuple[int, str] | None:
    """返回正文中第一个 H1 的 (行下标, 文本)；跳过 fenced code。"""

    fence: str | None = None
    for index, line in enumerate(body.splitlines()):
        stripped = line.lstrip()
        fence_match = _FENCE_RE.match(stripped)
        if fence is not None:
            if fence_match and fence_match.group(1)[0] == fence:
                fence = None
            continue
        if fence_match:
            fence = fence_match.group(1)[0]
            continue

        heading = _H1_RE.match(stripped)
        if heading:
            return index, heading.group(1).rstrip("#").strip()
    return None


def _require_str(data: dict, key: str, where: str) -> str:
    """读取必填非空字符串。"""

    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise KnowledgeLoadError(f"{where}:{key}: must be a non-empty string")
    return value


def _require_list(data: dict, key: str, where: str) -> list[str]:
    """读取必填的非空字符串数组。"""

    value = data.get(key)
    if not isinstance(value, list) or not value:
        raise KnowledgeLoadError(f"{where}:{key}: must be a non-empty array")
    if not all(isinstance(item, str) and item.strip() for item in value):
        raise KnowledgeLoadError(
            f"{where}:{key}: items must be non-empty strings"
        )
    return value


def _yaml_error_line(exc: yaml.YAMLError) -> int:
    """把 PyYAML 的 0-based frontmatter 行号换成文件行号。"""

    mark = getattr(exc, "problem_mark", None)
    return 2 + mark.line if mark is not None else 2


def _source_path(path: Path, root: Path) -> str:
    """生成相对仓库根的 POSIX 路径，例如 knowledge/pwn-stack-rop.md。"""

    try:
        return path.resolve().relative_to(root.resolve().parent).as_posix()
    except ValueError as exc:
        raise KnowledgeLoadError(
            f"{path}: cannot resolve source path relative to {root.parent}"
        ) from exc
