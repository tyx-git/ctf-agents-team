"""Convert exp records into record/access/fail vector chunks."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata

from .models import ExpChunk, ExpRecord


def record_hash(record: ExpRecord) -> str:
    """Hash a record's source JSON in canonical form for incremental updates."""

    payload = json.dumps(record.raw, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def chunk_record(record: ExpRecord, version: int = 1) -> list[ExpChunk]:
    """Create record/access/fail chunks for a single exp record."""

    base_id = f"exp:{record.challenge.lower()}:{slugify(record.name)}"
    tags = technique_tags(record.technique)
    digest = record_hash(record)

    chunks = [
        ExpChunk(
            id=base_id,
            content=_record_content(record),
            challenge=record.challenge,
            name=record.name,
            technique=record.technique,
            status=record.status,
            technique_tag=tags,
            kind="record",
            version=version,
            record_hash=digest,
        )
    ]

    for index, experience in enumerate(record.experience):
        chunks.append(
            ExpChunk(
                id=f"{base_id}:access-{index}",
                content=_access_content(record, experience),
                challenge=record.challenge,
                name=record.name,
                technique=record.technique,
                status=record.status,
                technique_tag=tags,
                kind="access",
                version=version,
                record_hash=digest,
            )
        )

    for index, failure in enumerate(record.failed_attempts):
        chunks.append(
            ExpChunk(
                id=f"{base_id}:fail-{index}",
                content=_fail_content(record, failure.approach, failure.why_failed, failure.lesson),
                challenge=record.challenge,
                name=record.name,
                technique=record.technique,
                status=record.status,
                technique_tag=tags,
                kind="fail",
                version=version,
                approach=failure.approach,
                why_failed=failure.why_failed,
                lesson=failure.lesson,
                record_hash=digest,
            )
        )

    return chunks


def chunk_records(records: list[ExpRecord], version: int = 1) -> list[ExpChunk]:
    chunks: list[ExpChunk] = []
    for record in records:
        chunks.extend(chunk_record(record, version=version))
    return chunks


def technique_tags(technique: str) -> list[str]:
    return [normalize_tag(part) for part in technique.split(" + ") if normalize_tag(part)]


def normalize_tag(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def slugify(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value).lower()
    slug = re.sub(r"[^a-z0-9一-鿿]+", "-", normalized).strip("-")
    return slug or hashlib.sha1(value.encode("utf-8")).hexdigest()[:12]


def _record_content(record: ExpRecord) -> str:
    lines = [
        f"分类: {record.challenge}",
        f"题目: {record.name}",
        f"技术链: {record.technique}",
        f"状态: {record.status}",
        "成功经验:",
    ]
    lines.extend(f"- {item}" for item in record.experience)
    if record.failed_attempts:
        lines.append("失败方向:")
        for failure in record.failed_attempts:
            lines.append(f"- 尝试: {failure.approach}; 失败原因: {failure.why_failed}; 教训: {failure.lesson}")
    if record.artifacts:
        lines.append("参数快照:")
        for key, value in sorted(record.artifacts.items()):
            lines.append(f"- {key}: {value}")
    return "\n".join(lines)


def _access_content(record: ExpRecord, experience: str) -> str:
    return "\n".join(
        [
            f"分类: {record.challenge}",
            f"题目: {record.name}",
            f"技术链: {record.technique}",
            f"成功经验: {experience}",
        ]
    )


def _fail_content(record: ExpRecord, approach: str, why_failed: str, lesson: str) -> str:
    return "\n".join(
        [
            f"分类: {record.challenge}",
            f"题目: {record.name}",
            f"技术链: {record.technique}",
            "失败方向:",
            f"尝试: {approach}",
            f"失败原因: {why_failed}",
            f"教训: {lesson}",
        ]
    )
