"""读取 exp JSONL 文件并构造类型化的 ExpRecord。

这里只做结构检查：JSON 形状、字段白名单、类型、枚举和目录映射。
内容质量规则（长度限制、推测词、敏感内容）仍由写入入口
``scripts/AddExp.py`` 负责。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from contracts import ExpRecord, FailedAttempt
from ids import exp_record_id

# 这些枚举和目录映射是解析层的硬约束：与 AddExp.py 的写入规则保持一致；
# 出现不一致时整批拒绝，避免把错分类的数据写进索引。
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
    """exp JSONL 无法安全加载时抛出。"""


def load_exp_records(exp_dir: str | Path) -> tuple[list[ExpRecord], list[str]]:
    """加载 ``exp_dir`` 下所有非空 JSONL 记录。

    返回 ``(records, warnings)``。空分类文件只产生 warning；
    结构错误抛出 ``ExpLoadError``，整批中止。
    """

    root = Path(exp_dir)
    if not root.exists():
        raise ExpLoadError(f"{root}: exp directory not found")
    if not root.is_dir():
        raise ExpLoadError(f"{root}: exp path is not a directory")

    # 只扫描 exp/<category>/<category>.jsonl 这一层，避免误读其他 JSONL。
    paths = sorted(root.glob("*/*.jsonl"))
    records: list[ExpRecord] = []
    warnings: list[str] = []
    # record_id 由 challenge+题名决定；重复说明数据冲突，必须整批中止。
    seen: dict[str, tuple[str, int]] = {}

    if not paths:
        warnings.append(f"{root}: no JSONL files")

    for path in paths:
        source_path = _source_path(path, root)
        loaded_in_file = 0
        try:
            with path.open("r", encoding="utf-8") as handle:
                for line_number, line in enumerate(handle, start=1):
                    # 允许用空行分隔记录；空行跳过，但物理行号仍照常计数。
                    if not line.strip():
                        continue
                    loaded_in_file += 1
                    try:
                        data = json.loads(line)
                    except json.JSONDecodeError as exc:
                        # 带 file:line 抛错，构建日志可以直接定位到出错行。
                        raise ExpLoadError(
                            f"{source_path}:{line_number}: invalid JSON: {exc}"
                        ) from exc

                    record = _record_from_json(data, path, line_number, root)
                    # 同一个 record_id 出现在多个文件/行时，说明题名冲突，不能继续构建。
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
            # 编码问题同样视为整批错误，避免部分记录被静默丢弃。
            raise ExpLoadError(f"{source_path}: invalid utf-8") from exc
        except OSError as exc:
            raise ExpLoadError(f"{source_path}: cannot read: {exc}") from exc

        if loaded_in_file == 0:
            # 空分类文件是合法状态（例如 exp/forensics/），只提示不阻断。
            warnings.append(f"{source_path}: empty file")

    return records, warnings


def _record_from_json(
    data: object, path: Path, line_number: int, root: Path
) -> ExpRecord:
    """把一行 JSON 转成 ExpRecord；只校验结构，不执行业务规则。"""

    source_path = _source_path(path, root)
    # 统一错误前缀，保证所有结构错误都能回到原始 JSONL 行。
    where = f"{source_path}:{line_number}"

    if not isinstance(data, dict):
        raise ExpLoadError(f"{where}: record must be an object")

    # 字段白名单：缺字段、多字段都拒绝，避免契约随数据悄悄漂移。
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

    # 目录映射是最后一道结构约束，防止把 Pwn 记录写进 web 目录。
    category_dir = path.parent.name
    expected = EXPECTED_BY_DIR.get(category_dir)
    if expected is not None and challenge not in expected:
        raise ExpLoadError(
            f"{where}: challenge {challenge!r} does not match directory "
            f"{category_dir!r}"
        )

    # experience 是正文证据来源，这里只检查“非空字符串数组”；
    # 条数、长度、推测词等业务规则留给 AddExp.py。
    experience = data["experience"]
    if not isinstance(experience, list) or not all(
        isinstance(item, str) and item for item in experience
    ):
        raise ExpLoadError(
            f"{where}: experience must be a string array with non-empty items"
        )

    # 两个选填字段缺省为空，解析层负责补齐类型。
    failed_attempts = _failed_attempts(data.get("failed_attempts", []), where)
    artifacts = _artifacts(data.get("artifacts", {}), where)

    # 用规范化 JSON 计算记录指纹：忽略空白和键顺序，但保留全部字段。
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
    """校验 failed_attempts 的数组形状和严格的三个字段。"""

    if not isinstance(value, list):
        raise ExpLoadError(f"{where}: failed_attempts must be an array")

    attempts: list[FailedAttempt] = []
    for item in value:
        if not isinstance(item, dict):
            raise ExpLoadError(f"{where}: failed_attempts item must be an object")
        # 只允许 approach/why_failed/lesson，防止旧字段或拼写错误混入。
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
    """校验 artifacts 为字符串键、字符串/数字值的扁平字典。"""

    if not isinstance(value, dict):
        raise ExpLoadError(f"{where}: artifacts must be an object")

    artifacts: dict[str, str | int | float] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ExpLoadError(f"{where}: artifacts keys must be strings")
        # bool 是 int 的子类，必须显式排除，避免 True 被当成 1。
        if isinstance(item, bool) or not isinstance(item, (str, int, float)):
            raise ExpLoadError(
                f"{where}: artifacts values must be string or number"
            )
        artifacts[key] = item
    return artifacts


def _require_str(data: dict, key: str, where: str) -> str:
    """读取必填且非空的字符串，错误统一带 file:line。"""

    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise ExpLoadError(f"{where}: {key} must be a non-empty string")
    return value


def _source_path(path: Path, root: Path) -> str:
    """生成相对仓库根的 POSIX 路径，例如 exp/pwn/pwn.jsonl。"""

    try:
        # 以 exp 的父目录为基准存相对路径，索引迁移到别的机器仍然可用。
        return path.resolve().relative_to(root.resolve().parent).as_posix()
    except ValueError as exc:
        # 跨盘符或路径越界时直接报错，绝不把绝对路径写进索引。
        raise ExpLoadError(
            f"{path}: cannot resolve source path relative to {root.parent}"
        ) from exc
