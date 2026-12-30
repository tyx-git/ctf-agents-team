"""三态阈值校准：在 answerable 与 no-answer 的置信度重叠区里选一个切点。

只做“离线校准 + 报告”，不改 :class:`retrieval.hybrid.Thresholds` 的默认值：
默认值是线上行为，改它需要单独评审。校准结果写进
``rag/evaluation/thresholds.json``，报告里同时记录 index_hash 与查询集指纹，
避免拿旧索引的结论套到新索引上。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import term

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QUERIES = REPO_ROOT / "rag" / "evaluation" / "queries.jsonl"
DEFAULT_REPORT = REPO_ROOT / "rag" / "evaluation" / "thresholds.json"
DEFAULT_EVAL_REPORT = REPO_ROOT / "rag" / "data" / "eval.json"

# 当前线上取值；校准报告要把它们和推荐值并排展示。
CURRENT_ANSWER = 0.6374
CURRENT_WEAK = 0.5900


def _confidence(item: Mapping[str, Any]) -> float:
    diagnostics = item.get("diagnostics") or {}
    return float(diagnostics.get("top_confidence") or 0.0)


def _exact_name(item: Mapping[str, Any]) -> bool:
    diagnostics = item.get("diagnostics") or {}
    return bool(diagnostics.get("top_exact_name"))


def queries_sha256(path: str | Path) -> str | None:
    """标注集指纹：文件字节的 sha256，先把 CRLF 折成 LF。

    以前 ``retrieval.py`` 用“逐行 json.dumps”的算法，``thresholds.main`` 在报告
    缺该字段时回退到原始字节，同一字段存在两种值；现在统一成文件哈希。先折行尾，
    避免 Windows 检出（CRLF）与 Linux CI（LF）得出不同指纹。
    """

    try:
        raw = Path(path).read_bytes().replace(b"\r\n", b"\n")
    except OSError:
        return None
    return hashlib.sha256(raw).hexdigest()


def sweep(
    report: Mapping[str, Any],
    *,
    margin: float = 0.05,
    step: float = 0.001,
) -> dict[str, Any]:
    """扫描 answer 阈值，返回最佳点、候选与重叠区间。

    ``report`` 是 ``evaluation.retrieval`` 的 ``--json`` 输出；只读
    ``requires_no_answer`` 与 ``diagnostics.top_confidence``/``top_exact_name``，
    因此与产生该报告时用的阈值无关，可重复扫描。
    """

    if step <= 0:
        raise ValueError("step must be positive")
    if margin < 0:
        raise ValueError("margin must be non-negative")

    answerable = [item for item in report["queries"] if not item["requires_no_answer"]]
    no_answer = [item for item in report["queries"] if item["requires_no_answer"]]
    if not answerable or not no_answer:
        raise ValueError("阈值校准需要同时有 answerable 与 no-answer 查询")

    answerable_min = min(_confidence(item) for item in answerable)
    no_answer_max = max(_confidence(item) for item in no_answer)

    low = min(answerable_min, no_answer_max)
    high = max(answerable_min, no_answer_max)
    candidates: list[dict[str, Any]] = []
    threshold = low
    while threshold <= high + 1e-9:
        candidates.append(_score_at(threshold, answerable, no_answer, margin))
        threshold = round(threshold + step, 6)

    candidates.sort(
        key=lambda item: (-item["balanced_accuracy"], -item["answerable_recall"], item["answer"])
    )
    best = candidates[0]

    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "query_count": len(report["queries"]),
        "answerable": len(answerable),
        "no_answer": len(no_answer),
        "overlap": {
            "answerable_min": answerable_min,
            "no_answer_max": no_answer_max,
            "width": round(no_answer_max - answerable_min, 6),
            "separable": no_answer_max < answerable_min,
        },
        "current": {
            "answer": CURRENT_ANSWER,
            "weak": CURRENT_WEAK,
            **_score_at(CURRENT_ANSWER, answerable, no_answer, margin),
        },
        "best": best,
        "candidates": candidates[:5],
        "provenance": {
            "index_hash": report.get("index_hash"),
            "queries_sha256": report.get("queries_sha256"),
            "k": report.get("k"),
            "candidate_limit": report.get("candidate_limit"),
        },
    }


def _score_at(
    answer: float,
    answerable: Sequence[Mapping[str, Any]],
    no_answer: Sequence[Mapping[str, Any]],
    margin: float,
) -> dict[str, Any]:
    """在给定 answer 阈值下算 balanced accuracy 与误判清单。"""

    # 精确题名命中会被三态直接判 grounded，与阈值无关，这里同样视为已判正。
    def grounded(item: Mapping[str, Any]) -> bool:
        return _exact_name(item) or _confidence(item) >= answer

    false_positives = [item["query_id"] for item in no_answer if grounded(item)]
    false_negatives = [item["query_id"] for item in answerable if not grounded(item)]

    no_answer_recall = 1.0 - len(false_positives) / len(no_answer)
    answerable_recall = 1.0 - len(false_negatives) / len(answerable)
    return {
        "answer": round(answer, 6),
        "weak": round(max(0.0, answer - margin), 6),
        "balanced_accuracy": round((no_answer_recall + answerable_recall) / 2, 6),
        "no_answer_recall": round(no_answer_recall, 6),
        "answerable_recall": round(answerable_recall, 6),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
    }


def load_threshold_report(path: str | Path) -> dict[str, Any]:
    """读取已写入的校准报告，供 ``evaluation.retrieval --compare-thresholds`` 使用。"""

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if "best" not in data or "overlap" not in data:
        raise ValueError(f"不是有效的阈值校准报告: {path}")
    return data


def _print_report(report: Mapping[str, Any], console: term.Console | None = None) -> None:
    console = term.make_console(sys.stdout) if console is None else console
    overlap = report["overlap"]

    def line(pairs: Sequence[tuple[str, object, str]]) -> None:
        console.write_line(
            " ".join(
                f"{console.paint(label, 'label')}={console.paint(str(value), token)}"
                for label, value, token in pairs
            )
        )

    line(
        [
            ("queries", report["query_count"], "number"),
            ("answerable", report["answerable"], "number"),
            ("no_answer", report["no_answer"], "number"),
        ]
    )
    line(
        [
            ("answerable_min", f"{overlap['answerable_min']:.4f}", "number"),
            ("no_answer_max", f"{overlap['no_answer_max']:.4f}", "number"),
            ("overlap", f"{overlap['width']:.4f}", "warn"),
            ("separable", overlap["separable"], "ok" if overlap["separable"] else "error"),
        ]
    )
    current = report["current"]
    best = report["best"]
    line(
        [
            ("current_answer", current["answer"], "number"),
            ("current_bacc", f"{current['balanced_accuracy']:.4f}", "warn"),
            ("best_answer", best["answer"], "number"),
            ("best_weak", best["weak"], "number"),
            ("best_bacc", f"{best['balanced_accuracy']:.4f}", "ok"),
        ]
    )
    if best["false_positives"]:
        console.write_line(
            f"{console.paint('假阳', 'error')}: {', '.join(best['false_positives'])}"
        )
    if best["false_negatives"]:
        console.write_line(
            f"{console.paint('假阴', 'warn')}: {', '.join(best['false_negatives'])}"
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sweep three-state thresholds against an eval report")
    parser.add_argument("--from-report", default=str(DEFAULT_EVAL_REPORT))
    parser.add_argument("--queries", default=str(DEFAULT_QUERIES))
    parser.add_argument("--out", default=str(DEFAULT_REPORT))
    parser.add_argument("--margin", type=float, default=0.05)
    parser.add_argument("--step", type=float, default=0.001)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    source = Path(args.from_report)
    if not source.is_file():
        print(
            f"缺少评测报告 {source}；先运行 "
            r"python -m evaluation.retrieval --json > data\eval.json",
            file=sys.stderr,
        )
        return 2

    report = json.loads(source.read_text(encoding="utf-8"))
    report["queries_sha256"] = queries_sha256(Path(args.queries))
    result = sweep(report, margin=args.margin, step=args.step)

    if args.write:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        console = term.make_console(sys.stdout)
        _print_report(result, console)
        if args.write:
            console.write_line(
                f"{console.paint('写入', 'ok')} {console.paint(str(args.out), 'path')}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
