"""``python -m evaluation.generation`` 的入口，委托给 ``metrics.main``。"""

from __future__ import annotations

from evaluation.generation.metrics import main

if __name__ == "__main__":
    raise SystemExit(main())
