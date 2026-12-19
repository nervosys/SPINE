#!/usr/bin/env python3
"""Compare Criterion benchmark estimates against a baseline and fail on regressions.

Usage:
    python scripts/bench_regression.py --criterion-dir target/criterion --baseline baselines/bench.json
    python scripts/bench_regression.py --criterion-dir target/criterion --write-baseline baselines/bench.json
    python scripts/bench_regression.py --self-test
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def collect_criterion_medians(criterion_dir: Path) -> dict[str, float]:
    """Walk Criterion output directory and collect `new/estimates.json` median point estimates (ns)."""
    results: dict[str, float] = {}
    if not criterion_dir.exists():
        return results
    for est_path in sorted(criterion_dir.rglob("new/estimates.json")):
        rel = est_path.parent.parent.relative_to(criterion_dir)
        bench_name = rel.as_posix()
        data = json.loads(est_path.read_text(encoding="utf-8"))
        median = data.get("median", {}).get("point_estimate")
        if isinstance(median, (int, float)) and median > 0:
            results[bench_name] = float(median)
    return results


def compare_medians(
    baseline: dict[str, float],
    current: dict[str, float],
    max_regression_pct: float,
) -> tuple[list[dict[str, float | str]], list[str]]:
    """Return `(regressions, ok_lines)` comparing `current` against `baseline`."""
    regressions: list[dict[str, float | str]] = []
    ok_lines: list[str] = []
    for name in sorted(baseline):
        if name not in current:
            continue
        base_ns = baseline[name]
        curr_ns = current[name]
        if base_ns <= 0:
            continue
        delta_pct = ((curr_ns - base_ns) / base_ns) * 100.0
        if delta_pct > max_regression_pct:
            regressions.append(
                {
                    "name": name,
                    "baseline_ns": base_ns,
                    "current_ns": curr_ns,
                    "delta_pct": round(delta_pct, 2),
                }
            )
        else:
            ok_lines.append(
                f"OK  {name}: {base_ns:.1f}ns -> {curr_ns:.1f}ns ({delta_pct:+.2f}%)"
            )
    return regressions, ok_lines


def self_test() -> int:
    baseline = {"wire/encode": 100.0, "wire/decode": 200.0}
    pass_current = {"wire/encode": 110.0, "wire/decode": 195.0}
    regs, ok = compare_medians(baseline, pass_current, max_regression_pct=15.0)
    assert not regs, f"unexpected regressions: {regs}"
    assert len(ok) == 2

    fail_current = {"wire/encode": 125.0, "wire/decode": 200.0}
    regs, _ = compare_medians(baseline, fail_current, max_regression_pct=15.0)
    assert len(regs) == 1 and regs[0]["name"] == "wire/encode", f"expected regression: {regs}"
    print("bench_regression.py self-test: OK (2/2 checks passed)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Check Criterion benchmarks for regressions.")
    parser.add_argument("--criterion-dir", type=Path, help="Path to target/criterion directory")
    parser.add_argument("--baseline", type=Path, help="Path to baseline JSON mapping bench -> ns")
    parser.add_argument(
        "--write-baseline",
        type=Path,
        help="Write collected medians to this JSON path and exit 0",
    )
    parser.add_argument(
        "--max-regression-pct",
        type=float,
        default=15.0,
        help="Maximum allowed median latency increase percentage (default: 15.0)",
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit checks")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    if args.criterion_dir is None:
        parser.error("--criterion-dir is required unless --self-test is passed")

    current = collect_criterion_medians(args.criterion_dir)
    if args.write_baseline is not None:
        args.write_baseline.parent.mkdir(parents=True, exist_ok=True)
        args.write_baseline.write_text(
            json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"Wrote {len(current)} benchmark baseline(s) to {args.write_baseline}")
        return 0

    if args.baseline is None or not args.baseline.exists():
        print("Baseline file not found; nothing to compare.", file=sys.stderr)
        return 2

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    regressions, ok_lines = compare_medians(baseline, current, args.max_regression_pct)
    for line in ok_lines:
        print(line)
    if regressions:
        for reg in regressions:
            print(
                f"REGRESSION {reg['name']}: {reg['baseline_ns']:.1f}ns -> "
                f"{reg['current_ns']:.1f}ns ({reg['delta_pct']:+.2f}% > +{args.max_regression_pct:.1f}%)",
                file=sys.stderr,
            )
        return 1
    print(f"All {len(ok_lines)} compared benchmark(s) within +{args.max_regression_pct:.1f}% threshold.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
