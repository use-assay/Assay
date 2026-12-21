#!/usr/bin/env python3
"""Compare two Go benchmark runs with benchstat and fail on large regressions.

Usage: bench_regression.py BASE.txt HEAD.txt [--threshold 20]

Runs `benchstat BASE.txt HEAD.txt` (benchstat must be on PATH) and prints the
table. Any row whose head-vs-base change is a regression larger than the
threshold percentage with statistical significance (p < 0.05) is listed as a
failure and makes the script exit 1. Time and allocation rows are both checked.
"""

import argparse
import re
import shutil
import subprocess
import sys

ROW_CHANGE = re.compile(r"([+-]\d+(?:\.\d+)?)%")
P_VALUE = re.compile(r"p=(\d+(?:\.\d+)?)")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--threshold", type=float, default=20.0)
    args = parser.parse_args()

    benchstat = shutil.which("benchstat")
    if not benchstat:
        print("bench_regression: benchstat is not installed or not on PATH", file=sys.stderr)
        return 2
    proc = subprocess.run(
        [benchstat, "-alpha=0.05", args.base, args.head],
        text=True,
        capture_output=True,
    )
    sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    if proc.returncode != 0:
        return proc.returncode

    regressions = []
    for line in proc.stdout.splitlines():
        percent = ROW_CHANGE.search(line)
        pvalue = P_VALUE.search(line)
        if not percent or not pvalue:
            continue
        change = float(percent.group(1))
        p = float(pvalue.group(1))
        if change > args.threshold and p < 0.05:
            regressions.append((change, p, line.strip()))

    if regressions:
        print(
            f"\nbench_regression: {len(regressions)} statistically significant "
            f"regression(s) above {args.threshold:g}%:",
            file=sys.stderr,
        )
        for change, p, line in regressions:
            print(f"  {change:+.1f}% (p={p:g}) {line}", file=sys.stderr)
        return 1
    print(f"\nbench_regression: no regression above {args.threshold:g}% (p<0.05)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
