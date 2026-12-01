from __future__ import annotations

from pathlib import Path

import pytest

from sources.exp import load_exp_records
from tagging import FACETS, TAG_TAXONOMY_VERSION, extract_technique, technique_tags

REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"


@pytest.fixture(scope="module")
def records():
    loaded, _ = load_exp_records(EXP_DIR)
    return loaded


def _assert_valid_tags(tags: list[str]) -> None:
    assert tags, "命中的步骤不应产生空标签"
    assert len(tags) == len(set(tags)), "同一记录内标签不应重复"
    for tag in tags:
        assert " " not in tag
        facet, _, key = tag.partition(".")
        assert facet in FACETS
        assert key, f"标签缺少 key: {tag}"


def test_all_repo_technique_steps_are_covered(records):
    total_steps = 0
    for record in records:
        extraction = extract_technique(record.technique)
        total_steps += len(extraction.steps)
        assert extraction.unmatched == []
        _assert_valid_tags(extraction.tags)

    assert total_steps == 134


def test_version_is_explicit():
    assert TAG_TAXONOMY_VERSION == "1.0.0"


def test_named_technique_is_not_split():
    extraction = extract_technique("ret2libc / ret2dlresolve")

    assert extraction.steps == ["ret2libc / ret2dlresolve"]
    assert extraction.tags == ["tech.ret2libc", "tech.ret2dlresolve"]


def test_named_algorithm_is_kept_whole():
    assert technique_tags("AES-256-CBC") == ["tech.aes_256_cbc"]
    assert technique_tags("GF(2^8) matrix inverse") == ["tech.gf2_matrix_inverse"]


def test_chinese_and_english_surface_forms_share_tags():
    assert technique_tags("APK unpack") == technique_tags("APK 解包")
    assert technique_tags("JNI native analysis") == technique_tags("JNI 分析")


def test_unmatched_steps_are_reported_not_tagged():
    extraction = extract_technique("未知步骤 + 栈溢出")

    assert extraction.unmatched == ["未知步骤"]
    assert extraction.tags == ["vuln.stack_overflow"]


def test_split_only_on_step_separator():
    extraction = extract_technique("php://filter + 路径遍历")

    assert extraction.steps == ["php://filter", "路径遍历"]
    assert "tech.php://filter" not in extraction.tags


def test_technique_tags_is_deterministic():
    assert technique_tags("栈溢出 + ret2win") == technique_tags("栈溢出 + ret2win")
