from __future__ import annotations

from collections import Counter
from pathlib import Path

from chunking.knowledge import chunk_knowledge_doc
from contracts import KnowledgeDoc
from sources.knowledge import load_knowledge_docs

REPO_ROOT = Path(__file__).resolve().parents[3]
KNOWLEDGE_DIR = REPO_ROOT / "knowledge"


def _doc(body: str, title: str = "Test Doc") -> KnowledgeDoc:
    return KnowledgeDoc(
        title=title,
        categories=["pwn"],
        topics=["ROP"],
        signals=["ret2libc"],
        load_when="test",
        source_path="knowledge/test.md",
        body=body,
        body_start_line=1,
        record_id="knowledge:test",
        record_hash="0" * 64,
    )


def test_repo_knowledge_chunks_cover_all_sections():
    docs, _ = load_knowledge_docs(KNOWLEDGE_DIR)
    chunks = [chunk for doc in docs for chunk in chunk_knowledge_doc(doc)]

    md_files = sorted(KNOWLEDGE_DIR.glob("*.md"))
    assert len(docs) == len(md_files)
    assert {chunk.record_id for chunk in chunks} == {doc.record_id for doc in docs}
    assert len({chunk.chunk_id for chunk in chunks}) == len(chunks)
    assert all(chunk.content.strip() for chunk in chunks)
    assert Counter(chunk.kind for chunk in chunks) == {"section": len(chunks)}


def test_pwn_stack_rop_first_section_and_parts():
    docs, _ = load_knowledge_docs(KNOWLEDGE_DIR)
    doc = next(doc for doc in docs if doc.source_path == "knowledge/pwn-stack-rop.md")
    chunks = chunk_knowledge_doc(doc)

    assert chunks[0].chunk_id == "knowledge:pwn-stack-rop:section-table-of-contents"
    assert chunks[0].source_line == 34
    assert chunks[0].part_index == 0
    assert chunks[0].content.startswith("- [识别与 Triage]")
    assert any(chunk.part_index > 0 for chunk in chunks)
    assert any(chunk.chunk_id.endswith(":part-0") for chunk in chunks)


def test_knowledge_chunk_fields_and_tags():
    docs, _ = load_knowledge_docs(KNOWLEDGE_DIR)
    doc = next(doc for doc in docs if doc.source_path == "knowledge/pwn-stack-rop.md")
    chunks = chunk_knowledge_doc(doc)

    for chunk in chunks:
        assert chunk.source_type == "knowledge"
        assert chunk.kind == "section"
        assert chunk.evidence_role == "reference"
        assert chunk.record_id == doc.record_id
        assert chunk.challenge == "pwn"
        assert chunk.name == doc.title
        assert chunk.technique == ""
        assert chunk.status == ""
        assert chunk.item_index == -1
        assert chunk.tags
        assert all(tag.startswith(("topic:", "signal:")) for tag in chunk.tags)
        assert chunk.context_header.startswith("分类: pwn | 文档: ")
        assert chunk.chunk_id not in chunk.content


def test_long_h2_splits_into_unique_parts():
    body = "\n".join(
        [
            "# Big Doc",
            "## Big Section",
            "\n\n".join(["filler " * 50] * 20),
            "## Tail",
            "tail body",
        ]
    )
    chunks = chunk_knowledge_doc(_doc(body))
    parts = [
        chunk for chunk in chunks if "section-big-section" in chunk.chunk_id
    ]

    assert len(parts) > 1
    assert {chunk.part_index for chunk in parts} == set(range(len(parts)))
    assert len({chunk.chunk_id for chunk in parts}) == len(parts)
    assert all(chunk.chunk_id.endswith(f":part-{chunk.part_index}") for chunk in parts)


def test_long_h2_parts_do_not_overlap():
    paragraphs = [f"[M{i}] " + "filler " * 20 for i in range(50)]
    body = (
        "# Doc\n\n## Big\n\n"
        + "\n\n".join(paragraphs)
        + "\n\n## Tail\n\ntail\n"
    )
    chunks = chunk_knowledge_doc(_doc(body))
    parts = [chunk for chunk in chunks if "section-big" in chunk.chunk_id]

    assert len(parts) > 1
    all_text = "\n".join(chunk.content for chunk in parts)
    for index in range(50):
        marker = f"[M{index}]"
        assert all_text.count(marker) == 1


def test_code_fence_is_kept_in_one_chunk():
    body = "\n".join(
        [
            "# Code Doc",
            "## Code Section",
            "intro " * 900,
            "### Sample",
            "```python",
            "print('hello')",
            "```",
            "## Tail",
            "tail body",
        ]
    )
    chunks = chunk_knowledge_doc(_doc(body))

    code_chunks = [chunk for chunk in chunks if "```python" in chunk.content]
    assert len(code_chunks) == 1
    assert code_chunks[0].content.count("```") == 2
    assert "print('hello')" in code_chunks[0].content


def test_duplicate_h2_keys_get_unique_ids():
    body = "# Doc\n\n## Repeat\n\nalpha\n\n## Repeat\n\nbeta\n"
    chunks = chunk_knowledge_doc(_doc(body))

    assert len(chunks) == 2
    assert len({chunk.chunk_id for chunk in chunks}) == 2
    assert chunks[0].chunk_id == "knowledge:test:section-repeat"
    assert chunks[1].chunk_id == "knowledge:test:section-repeat-2"


def test_empty_body_returns_no_chunks():
    assert chunk_knowledge_doc(_doc("")) == []


def test_split_parts_anchor_at_first_content_line():
    paragraphs = [f"[P{i}] " + "filler " * 40 for i in range(30)]
    body = "# Doc\n\n## Big\n\n" + "\n\n".join(paragraphs) + "\n"
    body_lines = body.splitlines()
    chunks = chunk_knowledge_doc(_doc(body))
    parts = [chunk for chunk in chunks if ":part-" in chunk.chunk_id]

    assert len(parts) > 1
    for chunk in parts:
        anchored = body_lines[chunk.source_line - 1].strip()
        first_content_line = chunk.content.splitlines()[0].strip()
        assert anchored == first_content_line


def test_section_chunk_anchors_at_heading_line():
    body = "# Doc\n\n## Short\n\nshort body\n"
    body_lines = body.splitlines()
    chunks = chunk_knowledge_doc(_doc(body))

    assert len(chunks) == 1
    assert chunks[0].source_line == 3
    assert body_lines[chunks[0].source_line - 1].startswith("## Short")


def test_repo_chunks_anchor_at_heading_or_own_first_line():
    docs, _ = load_knowledge_docs(KNOWLEDGE_DIR)
    texts = {
        doc.source_path: (KNOWLEDGE_DIR.parent / doc.source_path)
        .read_text(encoding="utf-8")
        .splitlines()
        for doc in docs
    }

    misaligned = []
    for doc in docs:
        lines = texts[doc.source_path]
        for chunk in chunk_knowledge_doc(doc):
            anchored = lines[chunk.source_line - 1].strip()
            first_content_line = chunk.content.splitlines()[0].strip()
            if anchored.startswith("#") or anchored == first_content_line:
                continue
            misaligned.append((chunk.chunk_id, chunk.source_line))

    assert misaligned == []
