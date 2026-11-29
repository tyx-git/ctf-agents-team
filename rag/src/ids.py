"""Stable identifiers for exp records and their chunks."""

from __future__ import annotations

import hashlib
import re
import unicodedata

_SLUG_SEPARATOR = re.compile(r"[^a-z0-9一-鿿]+")


def slugify(value: str) -> str:
    """Replicate the existing id slug: keep CJK, lowercase, hyphenate."""

    normalized = unicodedata.normalize("NFKD", value).lower()
    slug = _SLUG_SEPARATOR.sub("-", normalized).strip("-")
    return slug or hashlib.sha1(value.encode("utf-8")).hexdigest()[:12]


def exp_record_id(challenge: str, name: str) -> str:
    return f"exp:{challenge.lower()}:{slugify(name)}"


def exp_chunk_id(record_id: str, kind: str, index: int) -> str:
    if kind == "record":
        return record_id
    return f"{record_id}:{kind}-{index}"
