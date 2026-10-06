"""Data models for exp records and derived vector chunks."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ChunkKind = Literal["record", "access", "fail"]


@dataclass(frozen=True)
class FailedAttempt:
    approach: str
    why_failed: str
    lesson: str


@dataclass(frozen=True)
class ExpRecord:
    challenge: str
    name: str
    technique: str
    status: str
    experience: list[str]
    failed_attempts: list[FailedAttempt] = field(default_factory=list)
    artifacts: dict[str, str | int | float] = field(default_factory=dict)
    file: str = ""
    line: int = 0
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ExpChunk:
    id: str
    content: str
    challenge: str
    name: str
    technique: str
    status: str
    technique_tag: list[str]
    kind: ChunkKind
    version: int
    approach: str = ""
    why_failed: str = ""
    lesson: str = ""
    record_hash: str = ""

    @property
    def technique_tag_text(self) -> str:
        return ", ".join(self.technique_tag)
