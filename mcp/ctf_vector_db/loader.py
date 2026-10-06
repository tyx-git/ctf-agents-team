"""Load exp JSONL records without modifying source files."""

from __future__ import annotations

import json
from pathlib import Path

from .models import ExpRecord, FailedAttempt

VALID_CHALLENGES = {"Web", "Pwn", "Re", "Mobile", "Misc", "Crypto", "Forensics"}
VALID_STATUS = {"solved", "partial"}
EXPECTED_BY_DIR = {
    "web": {"Web"},
    "pwn": {"Pwn"},
    "re": {"Re", "Mobile"},
    "misc": {"Misc"},
    "crypto": {"Crypto"},
    "forensics": {"Forensics"},
}
REQUIRED_FIELDS = {"challenge", "name", "technique", "status", "experience"}
OPTIONAL_FIELDS = {"failed_attempts", "artifacts"}
ALLOWED_FIELDS = REQUIRED_FIELDS | OPTIONAL_FIELDS


class ExpLoadError(ValueError):
    """Raised when an exp JSONL record cannot be loaded safely."""


def load_exp_records(exp_dir: str | Path) -> tuple[list[ExpRecord], list[str]]:
    """Load all non-empty JSONL records under an exp directory.

    Returns `(records, warnings)`. Empty category files are warnings, not errors.
    """

    root = Path(exp_dir)
    records: list[ExpRecord] = []
    warnings: list[str] = []

    for path in sorted(root.glob("*/*.jsonl")):
        loaded_in_file = 0
        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                loaded_in_file += 1
                try:
                    data = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ExpLoadError(f"{path}:{line_number}: invalid JSON: {exc}") from exc
                records.append(_record_from_json(data, path, line_number, root))
        if loaded_in_file == 0:
            warnings.append(f"{path}: empty file")

    return records, warnings


def _record_from_json(data: object, path: Path, line_number: int, root: Path) -> ExpRecord:
    if not isinstance(data, dict):
        raise ExpLoadError(f"{path}:{line_number}: record must be an object")

    fields = set(data)
    missing = REQUIRED_FIELDS - fields
    extra = fields - ALLOWED_FIELDS
    if missing:
        raise ExpLoadError(f"{path}:{line_number}: missing fields: {sorted(missing)}")
    if extra:
        raise ExpLoadError(f"{path}:{line_number}: extra fields: {sorted(extra)}")

    challenge = _require_str(data, "challenge", path, line_number)
    name = _require_str(data, "name", path, line_number)
    technique = _require_str(data, "technique", path, line_number)
    status = _require_str(data, "status", path, line_number)

    if challenge not in VALID_CHALLENGES:
        raise ExpLoadError(f"{path}:{line_number}: invalid challenge: {challenge}")
    if status not in VALID_STATUS:
        raise ExpLoadError(f"{path}:{line_number}: invalid status: {status}")

    category_dir = path.parent.name
    expected = EXPECTED_BY_DIR.get(category_dir)
    if expected and challenge not in expected:
        raise ExpLoadError(
            f"{path}:{line_number}: challenge {challenge!r} does not match directory {category_dir!r}"
        )

    experience = data["experience"]
    if not isinstance(experience, list) or not all(isinstance(item, str) for item in experience):
        raise ExpLoadError(f"{path}:{line_number}: experience must be a string array")

    failed_attempts = []
    for item in data.get("failed_attempts", []):
        if not isinstance(item, dict):
            raise ExpLoadError(f"{path}:{line_number}: failed_attempts item must be an object")
        failed_attempts.append(
            FailedAttempt(
                approach=_require_str(item, "approach", path, line_number),
                why_failed=_require_str(item, "why_failed", path, line_number),
                lesson=_require_str(item, "lesson", path, line_number),
            )
        )

    artifacts = data.get("artifacts", {})
    if not isinstance(artifacts, dict):
        raise ExpLoadError(f"{path}:{line_number}: artifacts must be an object")
    for key, value in artifacts.items():
        if not isinstance(key, str) or not isinstance(value, (str, int, float)):
            raise ExpLoadError(f"{path}:{line_number}: artifacts values must be string or number")

    return ExpRecord(
        challenge=challenge,
        name=name,
        technique=technique,
        status=status,
        experience=experience,
        failed_attempts=failed_attempts,
        artifacts=artifacts,
        file=str(path.relative_to(root.parent)),
        line=line_number,
        raw=dict(data),
    )


def _require_str(data: dict, key: str, path: Path, line_number: int) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise ExpLoadError(f"{path}:{line_number}: {key} must be a non-empty string")
    return value
