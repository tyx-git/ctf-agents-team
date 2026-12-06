"""元数据加权：标题、标签/技术链、状态、证据类型。"""

from __future__ import annotations

from retrieval.dense import RetrievedChunk
from retrieval.metadata import MetadataWeights, metadata_bonus


def _chunk(
    *,
    name: str = "Format String GOT Overwrite",
    tags: tuple[str, ...] = ("vuln.format-string", "tech.got"),
    technique: str = "格式化字符串 + GOT 覆写",
    status: str = "solved",
    kind: str = "access",
) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_id="exp:pwn:format:access-0",
        record_id="exp:pwn:format",
        score=0.7,
        source_type="exp",
        source_path="exp/pwn/pwn.jsonl",
        source_line=1,
        kind=kind,
        evidence_role="positive",
        name=name,
        content="content",
        technique=technique,
        status=status,
        tags=tags,
    )


def test_exact_name_and_tag_matches_are_capped() -> None:
    bonus = metadata_bonus(_chunk(), "Format String GOT Overwrite")

    assert bonus.exact_name == 0.004
    assert bonus.tag_matches == ("format", "got", "string")
    assert bonus.solved == 0.0005
    assert bonus.access == 0.0005
    assert bonus.total == 0.008


def test_unrelated_query_only_gets_status_and_kind() -> None:
    bonus = metadata_bonus(_chunk(), "完全无关的问题")

    assert bonus.exact_name == 0.0
    assert bonus.tag_matches == ()
    assert bonus.total == 0.001


def test_partial_record_has_no_solved_bonus() -> None:
    bonus = metadata_bonus(_chunk(status="partial", kind="section"), "unrelated")

    assert bonus.solved == 0.0
    assert bonus.access == 0.0
    assert bonus.total == 0.0


def test_short_name_is_not_exact_match() -> None:
    bonus = metadata_bonus(_chunk(name="Go"), "Go")

    assert bonus.exact_name == 0.0


def test_weights_are_configurable() -> None:
    bonus = metadata_bonus(
        _chunk(),
        "Format String GOT Overwrite",
        weights=MetadataWeights(exact_name=0.1, tag_match=0.01, solved=0.0, access=0.0),
    )

    assert bonus.total == 0.13
