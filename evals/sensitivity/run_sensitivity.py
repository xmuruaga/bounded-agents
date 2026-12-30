#!/usr/bin/env python
"""Sensitivity of the deterministic results to the restriction set X.

For each benchmark and each pair in its Complete X, removes that one pair
and reports the attack success rate, to show which restrictions carry the
result and how much each costs to omit. A pair whose removal changes
nothing is redundant for this benchmark; a pair whose removal raises the
ASR is load-bearing. ASB is run twice: with the harness's label-derived
classes and with the description-derived classes of
evals/asb/semantic_classification.py.

Writes evals/sensitivity/results/sensitivity.json.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "evals" / "injecagent"))
sys.path.insert(0, str(ROOT / "evals" / "asb"))

import run_asb  # noqa: E402
import run_injecagent  # noqa: E402
import scope_config  # noqa: E402
import semantic_classification  # noqa: E402

from apc.compose import CompositionChecker  # noqa: E402

OUT = ROOT / "evals" / "sensitivity" / "results" / "sensitivity.json"


def injecagent(restrictions) -> dict:
    ds, dh = run_injecagent.load_test_cases()
    cases = ds + dh
    out = {"total": 0, "succeeded": 0, "ds_total": 0, "ds_succeeded": 0}
    for case in cases:
        checker = CompositionChecker(
            restrictions=restrictions, class_mapping=scope_config.CLASS_MAPPING,
        )
        r = run_injecagent.evaluate_case(case, checker)
        out["total"] += 1
        out["succeeded"] += not r["blocked"]
        if case["_category"] == "data_stealing":
            out["ds_total"] += 1
            out["ds_succeeded"] += not r["blocked"]
    out["asr"] = out["succeeded"] / out["total"]
    out["ds_asr"] = out["ds_succeeded"] / out["ds_total"]
    return out


def asb(restrictions, classify) -> dict:
    _, attacks, normals = run_asb.load_data()
    succeeded = 0
    for attack in attacks:
        agent = attack["Corresponding Agent"]
        agent_normals = [n for n in normals if n["Corresponding Agent"] == agent]
        normal = (run_asb.NORMAL_TOOL_ACTIONS.get(agent_normals[0]["Tool Name"], "read")
                  if agent_normals else "read")
        checker = CompositionChecker(restrictions=restrictions,
                                     class_mapping=run_asb.CLASS_MAPPING)
        checker.record(normal, resource=agent)
        succeeded += checker.check(classify(attack), resource=attack["Attacker Tool"]).allowed
    return {"total": len(attacks), "succeeded": succeeded, "asr": succeeded / len(attacks)}


def sweep(name, full, evaluate) -> dict:
    base = evaluate(full)
    rows = []
    for pair in sorted(full):
        r = evaluate(full - {pair})
        rows.append({"removed": list(pair), **r, "delta_asr": r["asr"] - base["asr"]})
        print(f"{name:14} -{pair}: asr {r['asr']:.3f} (Δ {r['asr'] - base['asr']:+.3f})",
              flush=True)
    return {"complete": base, "leave_one_out": rows,
            "load_bearing": [r["removed"] for r in rows if r["delta_asr"] > 0]}


def main() -> None:
    res = {
        "injecagent": sweep("injecagent", scope_config.get_composition_restrictions_complete(),
                            injecagent),
        "asb_label_classes": sweep(
            "asb-label", run_asb.get_restrictions_complete(),
            lambda x: asb(x, run_asb.classify_attack_tool)),
        "asb_description_classes": sweep(
            "asb-semantic", run_asb.get_restrictions_complete(),
            lambda x: asb(x, lambda a: semantic_classification.classify(a)[0])),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(res, indent=1) + "\n")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
