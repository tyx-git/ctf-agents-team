from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from sources.knowledge import KnowledgeLoadError, load_knowledge_docs

REPO_ROOT = Path(__file__).resolve().parents[3]
KNOWLEDGE_DIR = REPO_ROOT / "knowledge"

VALID_DOC = """---
title: Test Doc
categories:
  - pwn
topics:
  - ROP
signals:
  - ret2libc
load_when: test only
---
# Test Doc

## Section

body
"""


def _write_doc(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.write_text(text, encoding="utf-8")
    return path


def _load_one(tmp_path: Path, text: str):
    root = tmp_path / "knowledge"
    root.mkdir()
    _write_doc(root, "test.md", text)
    return load_knowledge_docs(root)


def test_repo_knowledge_corpus_loads():
    docs, warnings = load_knowledge_docs(KNOWLEDGE_DIR)

    md_files = sorted(KNOWLEDGE_DIR.glob("*.md"))
    assert len(docs) == len(md_files)
    assert len({doc.record_id for doc in docs}) == len(docs)
    assert all(doc.record_id.startswith("knowledge:") for doc in docs)
    assert any("ctfd-navigation.md" in warning for warning in warnings)


def test_pwn_stack_rop_metadata_and_body_start():
    docs, _ = load_knowledge_docs(KNOWLEDGE_DIR)
    doc = next(doc for doc in docs if doc.source_path == "knowledge/pwn-stack-rop.md")

    assert doc.record_id == "knowledge:pwn-stack-rop"
    assert doc.title == "CTF Pwn - Stack ROP 与 Ret2* 利用"
    assert doc.categories == ["pwn"]
    assert doc.body_start_line == 24
    assert doc.body.startswith("\n# CTF Pwn - Stack ROP 与 Ret2* 利用")
    assert len(doc.record_hash) == 64


def test_valid_doc_parses_body_and_hash(tmp_path: Path):
    docs, warnings = _load_one(tmp_path, VALID_DOC)
    doc = docs[0]

    assert not warnings
    assert doc.source_path == "knowledge/test.md"
    assert doc.body == "# Test Doc\n\n## Section\n\nbody\n"
    assert doc.body_start_line == 11
    assert doc.record_hash == hashlib.sha256(
        VALID_DOC.encode("utf-8")
    ).hexdigest()


def test_unknown_frontmatter_key_only_warns(tmp_path: Path):
    text = VALID_DOC.replace("load_when: test only", "load_when: test only\nextra: yes")
    docs, warnings = _load_one(tmp_path, text)

    assert len(docs) == 1
    assert any("unknown frontmatter keys" in warning for warning in warnings)


def test_title_h1_mismatch_only_warns(tmp_path: Path):
    text = VALID_DOC.replace("# Test Doc", "# Other Title")
    docs, warnings = _load_one(tmp_path, text)

    assert len(docs) == 1
    assert any("differs from H1" in warning for warning in warnings)


def test_missing_required_key_fails(tmp_path: Path):
    text = VALID_DOC.replace("topics:\n  - ROP\n", "")
    with pytest.raises(KnowledgeLoadError, match="topics"):
        _load_one(tmp_path, text)


def test_wrong_list_type_fails(tmp_path: Path):
    text = VALID_DOC.replace("  - ROP", "  - 1")
    with pytest.raises(KnowledgeLoadError, match="items must be non-empty strings"):
        _load_one(tmp_path, text)


def test_invalid_yaml_fails_with_path(tmp_path: Path):
    text = VALID_DOC.replace("title: Test Doc", "title: [broken")
    with pytest.raises(KnowledgeLoadError) as excinfo:
        _load_one(tmp_path, text)

    assert "invalid YAML" in str(excinfo.value)
    assert "knowledge/test.md" in str(excinfo.value)


def test_missing_frontmatter_fails(tmp_path: Path):
    with pytest.raises(KnowledgeLoadError, match="missing frontmatter opening"):
        _load_one(tmp_path, "# No frontmatter\n")


def test_missing_frontmatter_closing_fails(tmp_path: Path):
    with pytest.raises(KnowledgeLoadError, match="missing frontmatter closing"):
        _load_one(tmp_path, "---\ntitle: Test Doc\n")


def test_empty_file_fails(tmp_path: Path):
    with pytest.raises(KnowledgeLoadError, match="empty file"):
        _load_one(tmp_path, "")


def test_non_mapping_frontmatter_fails(tmp_path: Path):
    text = "---\n- just-a-list\n---\n# Test Doc\n"
    with pytest.raises(KnowledgeLoadError, match="frontmatter must be a mapping"):
        _load_one(tmp_path, text)
