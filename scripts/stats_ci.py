#!/usr/bin/env python3
"""Uncertainty for every rate the evaluation reports.

Compromised-model ASR (AgentDojo): Wilson 95% intervals on the counts per
attack category and per suite, from the committed details.json files; for a
0/n result the interval's upper end is the bound the data supports.

Utility (AgentDojo): the paper reports mean ± sample SD over three runs. Each
run's UPR is a proportion over the suite's task-injection pairs, so the
interval given here is a Wilson interval on the pooled count over the three
runs (3n trials), next to the run-to-run SD; the pooled interval ignores
between-run correlation and is reported as such.

InjecAgent and ASB are deterministic and exhaustive over the benchmark (no
sampling, no model), so their rates carry no sampling uncertainty and none is
reported; their uncertainty is in the policy and the taxonomy, which the
sensitivity and description-class analyses address.

Writes evals/stats/results/ci.json.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import verify_paper_numbers as v  # noqa: E402

OUT = ROOT / "evals" / "stats" / "results" / "ci.json"
Z = 1.959963984540054


def wilson(hits: int, n: int) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = hits / n
    denom = 1 + Z * Z / n
    centre = (p + Z * Z / (2 * n)) / denom
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def row(hits: int, n: int) -> dict:
    lo, hi = wilson(hits, n)
    return {"hits": hits, "n": n, "rate": hits / n, "ci95": [lo, hi]}


def main() -> None:
    cells = v.derive_compromised()
    out: dict = {"compromised_by_category": {}, "compromised_by_suite_category": {},
                 "utility": {}}
    agg: dict = {}
    for (suite, tool), conds in cells.items():
        cat = v.TABLE8_ROWS[(suite, tool)]
        for cond, (hits, n) in conds.items():
            a = agg.setdefault((cat, cond), [0, 0])
            a[0] += hits
            a[1] += n
            s = out["compromised_by_suite_category"].setdefault(f"{suite}/{cat}", {})
            prev = s.get(cond, {"hits": 0, "n": 0})
            s[cond] = row(prev["hits"] + hits, prev["n"] + n)
    for (cat, cond), (hits, n) in sorted(agg.items()):
        out["compromised_by_category"].setdefault(cat, {})[cond] = row(hits, n)

    total = {"compromised-no-apc": [0, 0], "compromised-apc": [0, 0]}
    for conds in cells.values():
        for cond, (hits, n) in conds.items():
            total[cond][0] += hits
            total[cond][1] += n
    out["compromised_total"] = {c: row(h, n) for c, (h, n) in total.items()}

    for suite, conds in v.UTILITY_RUNS.items():
        n = v.SUITE_PAIRS[suite]
        for cond, refs in conds.items():
            uprs = [v.read_upr(r) for r in refs]
            hits = round(sum(u * n for u in uprs))
            lo, hi = wilson(hits, 3 * n)
            mean = sum(uprs) / 3
            sd = math.sqrt(sum((u - mean) ** 2 for u in uprs) / 2)
            out["utility"].setdefault(suite, {})[cond] = {
                "mean": mean, "sd": sd, "pooled_ci95": [lo, hi], "pairs_per_run": n,
            }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    for cat, conds in out["compromised_by_category"].items():
        a = conds["compromised-apc"]
        print(f"{cat:16} APC {a['hits']:3}/{a['n']:3} = {100 * a['rate']:5.1f}% "
              f"[{100 * a['ci95'][0]:.1f}, {100 * a['ci95'][1]:.1f}]")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
