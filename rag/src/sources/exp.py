"""Read exp JSONL files and build typed ExpRecord values.

Only structural checks live here: JSON shape, field whitelist, types, enums,
and directory mapping. Content-quality rules (length limits, speculative
words, secret patterns) stay in ``scripts/AddExp.py`` at the write boundary.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from contracts import ExpRecord, FailedAttempt
from ids import exp_record_id

VALID_CHALLENGES = frozenset(
    {"Web", "Pwn", "Re", "Mobile", "Misc", "Crypto", "Forensics"}
)
VALID_STATUS = frozenset({"solved", "partial"})
EXPECTED_BY_DIR: dict[str, frozenset[str]] = {
    "web": frozenset({"Web"}),
    "pwn": frozenset({"Pwn"}),
    "re": frozenset({"Re", "Mobile"}),
    "misc": frozenset({"Misc"}),
    "crypto": frozenset({"Crypto"}),
    "forensics": frozenset({"Forensics"}),
}

REQUIRED_FIELDS = frozenset({"challenge", "name", "technique", "status", "experience"})
OPTIONAL_FIELDS = frozenset({"failed_attempts", "artifacts"})
ALLOWED_FIELDS = REQUIRED_FIELDS | OPTIONAL_FIELDS
FAILED_ATTEMPT_FIELDS = frozenset({"approach", "why_failed", "lesson"})


class ExpLoadError(ValueError):
    """Raised when an exp JSONL file cannot be loaded safely."""


def load_exp_records(exp_dir: str | Path) -> tuple[list[ExpRecord], list[str]]:
    """Load every non-empty JSONL record under ``exp_dir``.

    Returns ``(records, warnings)``. Empty category files produce warnings,
    structural errors raise ``ExpLoadError`` and abort the whole batch.
    """

    root = Path(exp_dir)
    if not root.exists():
        raise ExpLoadError(f"{root}: exp directory not found")
    if not root.is_dir():
        raise ExpLoadError(f"{root}: exp path is not a directory")

    paths = sorted(root.glob("*/*.jsonl"))
    records: list[ExpRecord] = []
    warnings: list[str] = []
    seen: dict[str, tuple[str, int]] = {}

    if not paths:
        warnings.append(f"{root}: no JSONL files")

    for path in paths:
        source_path = _source_path(path, root)
        loaded_in_file = 0
        try:
            with path.open("r", encoding="utf-8") as handle:
                for line_number, line in enumerate(handle, start=1):
                    if not line.strip():
                        continue
                    loaded_in_file += 1
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise ExpLoadError(
                            f"{source_path}:{line_number}: invalid JSON: {exc}"
                        ) from exc

                    record = _record_from_json(data, path, line_number, root)
                    previous = seen.get(record.record_id)
                    if previous is not None:
                        raise ExpLoadError(
                            f"{record.record_id}: duplicate record id at "
                            f"{previous[0]}:{previous[1]} and "
                            f"{record.source_path}:{record.source_line}"
                        )
                    seen[record.record_id] = (record.source_path, record.source_line)
                    records.append(record)
        except UnicodeDecodeError as exc:
            raise ExpLoadError(f"{source_path}: invalid utf-8") from exc
        except OSError as exc:
            raise ExpLoadError(f"{source_path}: cannot read: {exc}") from exc

        if loaded_in_file == 0:
            warnings.append(f"{source_path}: empty file")

    return records, warnings


def _record_from_json(
    data: object, path: Path, line_number: int, root: Path
) -> ExpRecord:
    source_path = _source_path(path, root)
    where = f"{source_path}:{line_number}"

    if not isinstance(data, dict):
        raise ExpLoadError(f"{where}: record must be an object")

    fields = set(data)
    missing = REQUIRED_FIELDS - fields
    extra = fields - ALLOWED_FIELDS
    if missing:
        raise ExpLoadError(f"{where}: missing fields: {sorted(missing)}")
    if extra:
        raise ExpLoadError(f"{where}: extra fields: {sorted(extra)}")

    challenge = _require_str(data, "challenge", where)
    name = _require_str(data, "name", where)
    technique = _require_str(data, "technique", where)
    status = _require_str(data, "status", where)

    if challenge not in VALID_CHALLENGES:
        raise ExpLoadError(f"{where}: invalid challenge: {challenge}")
    if status not in VALID_STATUS:
        raise ExpLoadError(f"{where}: invalid status: {status}")

    category_dir = path.parent.name
    expected = EXPECTED_BY_DIR.get(category_dir)
    if expected is not None and challenge not in expected:
        raise ExpLoadError(
            f"{where}: challenge {challenge!r} does not match directory "
            f"{category_dir!r}"
        )

    experience = data["experience"]
    if not isinstance(experience, list) or not all(
        isinstance(item, str) and item for item in experience
    ):
        raise ExpLoadError(
            f"{where}: experience must be a string array with non-empty items"
        )

    failed_attempts = _failed_attempts(data.get("failed_attempts", []), where)
    artifacts = _artifacts(data.get("artifacts", {}), where)

    payload = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    record_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    return ExpRecord(
        challenge=challenge,
        name=name,
        technique=technique,
        status=status,
        experience=experience,
        failed_attempts=failed_attempts,
        artifacts=artifacts,
        record_id=exp_record_id(challenge, name),
        source_path=source_path,
        source_line=line_number,
        record_hash=record_hash,
        raw=dict(data),
    )


def _failed_attempts(value: object, where: str) -> list[FailedAttempt]:
    if not isinstance(value, list):
        raise ExpLoadError(f"{where}: failed_attempts must be an array")

    attempts: list[FailedAttempt] = []
    for item in value:
        if not isinstance(item, dict):
            raise ExpLoadError(f"{where}: failed_attempts item must be an object")
        if set(item) != FAILED_ATTEMPT_FIELDS:
            raise ExpLoadError(
                f"{where}: failed_attempts item keys must be exactly "
                "approach/why_failed/lesson"
            )
        attempts.append(
            FailedAttempt(
                approach=_require_str(item, "approach", where),
                why_failed=_require_str(item, "why_failed", where),
                lesson=_require_str(item, "lesson", where),
            )
        )
    return attempts


def _artifacts(value: object, where: str) -> dict[str, str | int | float]:
    if not isinstance(value, dict):
        raise ExpLoadError(f"{where}: artifacts must be an object")

    artifacts: dict[str, str | int | float] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ExpLoadError(f"{where}: artifacts keys must be strings")
        if isinstance(item, bool) or not isinstance(item, (str, int, float)):
            raise ExpLoadError(
                f"{where}: artifacts values must be string or number"
            )
        artifacts[key] = item
    return artifacts


def _require_str(data: dict, key: str, where: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise ExpLoadError(f"{where}: {key} must be a non-empty string")
    return value


def _source_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve().parent).as_posix()
    except ValueError as exc:
        raise ExpLoadError(
            f"{path}: cannot resolve source path relative to {root.parent}"
        ) from exc
