from __future__ import annotations

from pathlib import Path

import pytest

from chunking import chunk_records
from contracts import ExpRecord, KnowledgeDoc
from sources.exp import load_exp_records
from sources.knowledge import load_knowledge_docs

REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"
KNOWLEDGE_DIR = REPO_ROOT / "knowledge"


def test_dispatch_handles_exp_and_knowledge():
    exp_records, _ = load_exp_records(EXP_DIR)
    docs, _ = load_knowledge_docs(KNOWLEDGE_DIR)
    record: ExpRecord = exp_records[0]
    doc: KnowledgeDoc = docs[0]

    chunks = chunk_records([record, doc])

    assert chunks[0].record_id == record.record_id
    assert chunks[0].kind in {"record", "access", "fail"}
    assert chunks[-1].record_id == doc.record_id
    assert chunks[-1].kind == "section"


def test_dispatch_rejects_unknown_type():
    with pytest.raises(TypeError, match="unsupported record type"):
        chunk_records([object()])
