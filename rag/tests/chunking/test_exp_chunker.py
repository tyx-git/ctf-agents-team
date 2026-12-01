from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from chunking.exp import chunk_exp_records, chunk_record, embed_text
from contracts import Chunk, ExpRecord
from sources.exp import load_exp_records
from tagging import TAG_TAXONOMY_VERSION, technique_tags

REPO_ROOT = Path(__file__).resolve().parents[3]
EXP_DIR = REPO_ROOT / "exp"
MANIFEST_PATH = REPO_ROOT / "mcp" / "data" / "index_manifest.json"


@pytest.fixture(scope="module")
def records() -> list[ExpRecord]:
    loaded, _ = load_exp_records(EXP_DIR)
    return loaded


@pytest.fixture(scope="module")
def chunks(records: list[ExpRecord]) -> list[Chunk]:
    return chunk_exp_records(records)


def _chunks_by_record(chunks: list[Chunk]) -> dict[str, list[Chunk]]:
    grouped: dict[str, list[Chunk]] = {}
    for chunk in chunks:
        grouped.setdefault(chunk.record_id, []).append(chunk)
    return grouped


def test_chunk_counts_match_current_baseline(chunks: list[Chunk]):
    assert len(chunks) == 274
    assert Counter(chunk.kind for chunk in chunks) == {
        "record": 34,
        "access": 188,
        "fail": 52,
    }


def test_chunk_ids_match_existing_manifest(chunks: list[Chunk]):
    if not MANIFEST_PATH.exists():
        pytest.skip("existing MCP manifest is not present")

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    expected = {
        chunk_id
        for entry in manifest["records"].values()
        for chunk_id in entry["chunk_ids"]
    }
    assert {chunk.chunk_id for chunk in chunks} == expected


def test_every_chunk_has_provenance(chunks: list[Chunk]):
    for chunk in chunks:
        assert chunk.record_id
        assert chunk.source_path.startswith("exp/")
        assert chunk.source_path.endswith(".jsonl")
        assert chunk.source_line >= 1
        assert "source_file" not in chunk.__dict__


def test_record_chunk_is_compact(records: list[ExpRecord], chunks: list[Chunk]):
    record = next(record for record in records if record.experience)
    chunk = next(
        chunk
        for chunk in chunks
        if chunk.record_id == record.record_id and chunk.kind == "record"
    )

    assert f"成功经验: {len(record.experience)} 条" in chunk.content
    assert f"失败方向: {len(record.failed_attempts)} 条" in chunk.content
    assert "标签:" not in chunk.content
    for experience in record.experience:
        assert experience not in chunk.content
    assert chunk.content != embed_text(chunk)


def test_record_chunk_keeps_artifacts_canonically(records: list[ExpRecord], chunks: list[Chunk]):
    record = next(record for record in records if record.artifacts)
    chunk = next(
        chunk
        for chunk in chunks
        if chunk.record_id == record.record_id and chunk.kind == "record"
    )
    expected = json.dumps(
        record.artifacts, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    assert f"参数快照: {expected}" in chunk.content


def test_access_chunks_contain_one_experience(records: list[ExpRecord], chunks: list[Chunk]):
    grouped = _chunks_by_record(chunks)
    record = next(record for record in records if record.experience)
    access_chunks = [c for c in grouped[record.record_id] if c.kind == "access"]

    assert len(access_chunks) == len(record.experience)
    for chunk in access_chunks:
        assert chunk.content == f"成功经验: {record.experience[chunk.item_index]}"
        assert chunk.context_header not in chunk.content


def test_fail_chunks_keep_negative_fields(records: list[ExpRecord], chunks: list[Chunk]):
    grouped = _chunks_by_record(chunks)
    record = next(record for record in records if record.failed_attempts)
    fail_chunks = [c for c in grouped[record.record_id] if c.kind == "fail"]

    assert len(fail_chunks) == len(record.failed_attempts)
    for chunk in fail_chunks:
        failure = record.failed_attempts[chunk.item_index]
        assert chunk.approach == failure.approach
        assert chunk.why_failed == failure.why_failed
        assert chunk.lesson == failure.lesson
        assert chunk.content == (
            f"尝试: {failure.approach}\n"
            f"失败原因: {failure.why_failed}\n"
            f"教训: {failure.lesson}"
        )


def test_context_header_and_embed_text(chunks: list[Chunk]):
    for chunk in chunks:
        assert chunk.context_header == (
            f"分类: {chunk.challenge} | 题目: {chunk.name} | "
            f"技术链: {chunk.technique}"
        )
        assert embed_text(chunk) == f"{chunk.context_header}\n{chunk.content}"
        assert chunk.token_count > 0


def test_roles_and_item_indexes(records: list[ExpRecord], chunks: list[Chunk]):
    by_id = {record.record_id: record for record in records}

    for chunk in chunks:
        record = by_id[chunk.record_id]
        if chunk.kind == "record":
            assert chunk.evidence_role == "summary"
            assert chunk.item_index == -1
        elif chunk.kind == "access":
            assert chunk.evidence_role == "positive"
            assert 0 <= chunk.item_index < len(record.experience)
        else:
            assert chunk.evidence_role == "negative"
            assert 0 <= chunk.item_index < len(record.failed_attempts)
        assert chunk.part_index == 0


def test_ids_keep_existing_format(chunks: list[Chunk]):
    ids = {chunk.chunk_id for chunk in chunks}

    assert "exp:misc:加密卷取证" in ids
    assert "exp:misc:加密卷取证:access-0" in ids
    assert "exp:crypto:maybeeasyrsa:fail-0" in ids


def test_hashes_are_deterministic_and_bound_to_content(records: list[ExpRecord]):
    first = chunk_exp_records(records)
    second = chunk_exp_records(records)

    assert [(c.chunk_id, c.content_hash, c.chunk_hash) for c in first] == [
        (c.chunk_id, c.content_hash, c.chunk_hash) for c in second
    ]

    for chunk in first:
        assert chunk.content_hash == hashlib.sha256(
            chunk.content.encode("utf-8")
        ).hexdigest()
        expected = hashlib.sha256(
            (
                f"{embed_text(chunk)}\n"
                f"{chunk.kind}:{chunk.item_index}:{chunk.part_index}:"
                f"{chunk.chunker_version}:{TAG_TAXONOMY_VERSION}:"
                f"{','.join(chunk.tags)}"
            ).encode("utf-8")
        ).hexdigest()
        assert chunk.chunk_hash == expected


def test_chunk_hash_changes_when_header_changes(records: list[ExpRecord]):
    record = next(record for record in records if record.experience)
    chunk = next(c for c in chunk_record(record) if c.kind == "record")
    changed = replace(chunk, context_header=chunk.context_header + " | extra")

    changed_hash = hashlib.sha256(
        (
            f"{embed_text(changed)}\n"
            f"{changed.kind}:{changed.item_index}:{changed.part_index}:"
            f"{changed.chunker_version}:{TAG_TAXONOMY_VERSION}:"
            f"{','.join(changed.tags)}"
        ).encode("utf-8")
    ).hexdigest()

    assert changed.chunk_id == chunk.chunk_id
    assert changed_hash != chunk.chunk_hash


def test_technique_tags_use_controlled_ids():
    assert technique_tags("Ret2libc + Stack Pivot +  ROP  ") == [
        "tech.ret2libc",
        "tech.stack_pivot",
        "tech.rop",
    ]


def test_schema_versions_are_recorded(chunks: list[Chunk]):
    for chunk in chunks:
        assert chunk.chunker_version == "3.0.0"
        assert chunk.schema_version == 1
