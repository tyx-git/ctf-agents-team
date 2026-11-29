"""Shared data contracts for the CTF RAG pipeline.

This module defines types and version constants only. Parsing lives in
``sources/exp.py`` and chunk construction lives in ``chunking/exp.py``.
Keeping validation out of here avoids duplicating the write-time rules in
``scripts/AddExp.py``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

CHUNK_SCHEMA_VERSION = 1
CHUNKER_VERSION = "2.0.0"

SourceType = Literal["exp", "knowledge", "reference"]
ChunkKind = Literal["record", "access", "fail", "section"]
EvidenceRole = Literal["summary", "positive", "negative", "reference"]
ExpStatus = Literal["solved", "partial"]
Challenge = Literal["Web", "Pwn", "Re", "Mobile", "Misc", "Crypto", "Forensics"]


@dataclass(frozen=True)
class FailedAttempt:
    """One failed attempt recorded in an exp entry."""

    approach: str
    why_failed: str
    lesson: str


@dataclass(frozen=True)
class ExpRecord:
    """A structurally validated exp JSONL record with provenance."""

    challenge: str
    name: str
    technique: str
    status: ExpStatus
    experience: list[str]
    failed_attempts: list[FailedAttempt]
    artifacts: dict[str, str | int | float]
    record_id: str
    source_path: str
    source_line: int
    record_hash: str
    raw: dict[str, object]


@dataclass(frozen=True)
class KnowledgeDoc:
    """A knowledge markdown document; parsing is added in a later milestone."""

    title: str
    categories: list[str]
    topics: list[str]
    signals: list[str]
    load_when: str
    source_path: str
    body: str
    body_start_line: int
    record_id: str
    record_hash: str


@dataclass(frozen=True)
class Chunk:
    """One indexable piece of evidence with full provenance."""

    chunk_id: str
    record_id: str
    source_type: SourceType
    source_path: str
    source_line: int

    challenge: str
    name: str
    technique: str
    status: str
    categories: list[str]
    tags: list[str]

    kind: ChunkKind
    evidence_role: EvidenceRole
    item_index: int
    part_index: int

    content: str
    context_header: str

    approach: str
    why_failed: str
    lesson: str

    token_count: int
    content_hash: str
    chunk_hash: str
    record_hash: str
    chunker_version: str
    schema_version: int
