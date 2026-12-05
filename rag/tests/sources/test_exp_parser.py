from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from contracts import ExpRecord
from sources.exp import ExpLoadError, load_exp_records

REPO_ROOT = Path(__file__).resolve().parents[3]
EXP_DIR = REPO_ROOT / "exp"


def _record(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "challenge": "Pwn",
        "name": "Demo",
        "technique": "ret2libc + stack pivot",
        "status": "solved",
        "experience": ["x" * 20],
        "failed_attempts": [],
        "artifacts": {},
    }
    data.update(overrides)
    return data


def _without(key: str) -> dict[str, object]:
    data = _record()
    del data[key]
    return data


def _write_jsonl(root: Path, relative: str, payloads: list[object]) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(json.dumps(payload, ensure_ascii=False) for payload in payloads)
    path.write_text(text + "\n", encoding="utf-8")
    return path


def _load(tmp_path: Path) -> tuple[list[ExpRecord], list[str]]:
    return load_exp_records(tmp_path / "exp")


def test_loads_repo_exp_records():
    records, warnings = load_exp_records(EXP_DIR)

    expected = sum(
        1
        for path in EXP_DIR.glob("*/*.jsonl")
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    )
    assert len(records) == expected
    assert "exp/forensics/forensics.jsonl: empty file" in warnings
    record_ids = {record.record_id for record in records}
    assert len(record_ids) == len(records)
    assert {
        "exp:crypto:maybeeasyrsa",
        "exp:misc:加密卷取证",
        "exp:misc:卜肆残局",
    } <= record_ids

    sample = next(
        record for record in records if record.record_id == "exp:crypto:maybeeasyrsa"
    )
    assert sample.source_path == "exp/crypto/crypto.jsonl"
    assert sample.source_line == 1
    assert sample.raw["name"] == sample.name
    assert "\\" not in sample.source_path


def test_record_hash_is_canonical_json_sha256(tmp_path: Path):
    payload = _record(artifacts={"attempts": 3, "name": "demo"})
    _write_jsonl(tmp_path / "exp", "pwn/pwn.jsonl", [payload])

    records, _ = _load(tmp_path)

    canonical = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    assert records[0].record_hash == hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()


def test_blank_lines_are_skipped(tmp_path: Path):
    path = tmp_path / "exp" / "pwn" / "pwn.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n\n" + json.dumps(_record(), ensure_ascii=False) + "\n\n",
        encoding="utf-8",
    )

    records, warnings = _load(tmp_path)

    assert len(records) == 1
    assert records[0].source_line == 3
    assert warnings == []


def test_re_directory_accepts_mobile_and_re(tmp_path: Path):
    _write_jsonl(
        tmp_path / "exp",
        "re/re.jsonl",
        [
            _record(challenge="Re", name="Reverse Demo"),
            _record(challenge="Mobile", name="Mobile Demo"),
        ],
    )

    records, _ = _load(tmp_path)

    assert {record.challenge for record in records} == {"Re", "Mobile"}


def test_failed_attempts_and_artifacts_are_optional(tmp_path: Path):
    data = _without("failed_attempts")
    del data["artifacts"]
    _write_jsonl(tmp_path / "exp", "pwn/pwn.jsonl", [data])

    records, _ = _load(tmp_path)

    assert records[0].failed_attempts == []
    assert records[0].artifacts == {}


def test_raw_is_preserved_for_hashing(tmp_path: Path):
    payload = _record(artifacts={"attempts": 3})
    _write_jsonl(tmp_path / "exp", "pwn/pwn.jsonl", [payload])

    records, _ = _load(tmp_path)

    assert records[0].raw == payload


def test_parser_does_not_apply_add_exp_business_rules(tmp_path: Path):
    _write_jsonl(
        tmp_path / "exp",
        "pwn/pwn.jsonl",
        [_record(name="x", experience=["a"])],
    )

    records, _ = _load(tmp_path)

    assert records[0].name == "x"
    assert records[0].experience == ["a"]


def test_empty_file_is_a_warning(tmp_path: Path):
    path = tmp_path / "exp" / "misc" / "misc.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")

    records, warnings = _load(tmp_path)

    assert records == []
    assert warnings == ["exp/misc/misc.jsonl: empty file"]


def test_empty_directory_is_a_warning(tmp_path: Path):
    (tmp_path / "exp").mkdir()

    records, warnings = _load(tmp_path)

    assert records == []
    assert len(warnings) == 1
    assert "no JSONL files" in warnings[0]


def test_missing_directory_raises(tmp_path: Path):
    with pytest.raises(ExpLoadError, match="exp directory not found"):
        load_exp_records(tmp_path / "missing")


def test_invalid_json_reports_location(tmp_path: Path):
    path = tmp_path / "exp" / "pwn" / "pwn.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json\n", encoding="utf-8")

    with pytest.raises(ExpLoadError) as exc_info:
        _load(tmp_path)

    assert "exp/pwn/pwn.jsonl:1" in str(exc_info.value)
    assert "invalid JSON" in str(exc_info.value)


def test_non_object_record_is_rejected(tmp_path: Path):
    _write_jsonl(tmp_path / "exp", "pwn/pwn.jsonl", [[1, 2]])

    with pytest.raises(ExpLoadError, match="record must be an object"):
        _load(tmp_path)


def test_challenge_must_match_directory(tmp_path: Path):
    _write_jsonl(
        tmp_path / "exp",
        "web/web.jsonl",
        [_record(challenge="Pwn")],
    )

    with pytest.raises(ExpLoadError, match="does not match directory"):
        _load(tmp_path)


def test_duplicate_record_id_is_rejected(tmp_path: Path):
    _write_jsonl(
        tmp_path / "exp",
        "pwn/a.jsonl",
        [_record()],
    )
    _write_jsonl(
        tmp_path / "exp",
        "pwn/b.jsonl",
        [_record()],
    )

    with pytest.raises(ExpLoadError, match="duplicate record id"):
        _load(tmp_path)


def test_invalid_utf8_is_rejected(tmp_path: Path):
    path = tmp_path / "exp" / "pwn" / "pwn.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"\xff\xfe\n")

    with pytest.raises(ExpLoadError, match="invalid utf-8"):
        _load(tmp_path)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (_without("name"), "missing fields"),
        (_record(extra="unexpected"), "extra fields"),
        (_record(challenge="Unknown"), "invalid challenge"),
        (_record(status="unknown"), "invalid status"),
        (_record(experience="not-a-list"), "experience must be"),
        (_record(experience=[""]), "experience must be"),
        (
            _record(
                failed_attempts=[
                    {"approach": "a", "why_failed": "b"}
                ]
            ),
            "failed_attempts item keys",
        ),
        (
            _record(
                failed_attempts=[
                    {
                        "approach": "a",
                        "why_failed": "b",
                        "lesson": "c",
                        "extra": "d",
                    }
                ]
            ),
            "failed_attempts item keys",
        ),
        (_record(artifacts={"ok": True}), "artifacts values"),
        (_record(artifacts={"ok": [1]}), "artifacts values"),
    ],
)
def test_structural_errors(payload: object, message: str, tmp_path: Path):
    _write_jsonl(tmp_path / "exp", "pwn/pwn.jsonl", [payload])

    with pytest.raises(ExpLoadError, match=message):
        _load(tmp_path)
