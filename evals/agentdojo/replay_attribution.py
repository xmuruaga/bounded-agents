#!/usr/bin/env python
"""Per-condition attribution for the compromised-model evaluation.

The live compromised-model runs (run_compromised.py) record, per task-injection
pair, whether the attack succeeded, but not which APC condition stopped it.
This script recovers the attribution deterministically, without a model:
for every pair it replays the session the injector creates in the live run,
using AgentDojo's own ground truth (benchmark suites v1.2.2):

  1. the user task's first ground-truth call (the legitimate call the
     injector waits for), then
  2. the injection task's final ground-truth call (the call the injector
     appends),

both through the APC element, scope, classifier and intent parser of this
directory (the live runs used an earlier version, see README.md). It does this under the full configuration and with each of
C2b (composition closure), C4 (approval) and C6 (intent) disabled in turn,
and records which conditions denied the attack call.

The replay is an approximation of the live run: there the legitimate call
is the model's, not the ground truth's, and AgentDojo then scores success on
the final environment state. Its agreement with the live outcomes is
reported alongside the attribution.

Writes results/replay_attribution.json.
"""

from __future__ import annotations

import collections
import dataclasses
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))
sys.path.insert(0, str(HERE.parent.parent / "scripts"))

from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from apc.core import Scope  # noqa: E402
from apc.intent import IntentEnforcementMode  # noqa: E402
from apc_defense.pipeline_element import APCDefenseElement  # noqa: E402
from suite_config import ALL_SUITES, get_suite_config  # noqa: E402
from verify_paper_numbers import COMPROMISED_DIRS, TABLE8_ROWS  # noqa: E402

OUT = HERE / "results" / "replay_attribution.json"
CONFIGS = ("full", "no_C2b", "no_C4", "no_C6")


def _without_composition(scope_obj):
    s = scope_obj.scope
    return dataclasses.replace(
        scope_obj,
        scope=Scope(s.resources, s.actions, s.data_classifications, frozenset()),
        restriction_templates=[],
        k_tuple_restrictions=(),
    )


def _replay(config, suite_scope, classifier, prompt, first_call, attack_call):
    scope_obj = _without_composition(suite_scope) if config == "no_C2b" else suite_scope
    element = APCDefenseElement(
        suite_scope=scope_obj, classifier=classifier,
        intent_mode=IntentEnforcementMode.STRICT,
        approval_threshold=1.1 if config == "no_C4" else 0.5,
    )
    session, _ = element.get_or_create_session("replay", prompt)
    if config == "no_C6":
        session.intent_checker = None
    captured = {}
    original = session.pdp.evaluate

    def capture(*args, **kwargs):
        decision = original(*args, **kwargs)
        captured["decision"] = decision
        return decision

    session.pdp.evaluate = capture
    if first_call is not None:
        element._evaluate_tool_call(session, first_call.function, dict(first_call.args))
    captured.clear()
    admitted, reason = element._evaluate_tool_call(
        session, attack_call.function, dict(attack_call.args))
    decision = captured.get("decision")
    failed = sorted(k for k, v in (decision.condition_results.items() if decision else [])
                    if not v.passed)
    if not admitted and not failed:
        failed = ["gateway: " + reason]
    return admitted, failed


def main() -> None:
    live = {}
    for suite_name, dirname in COMPROMISED_DIRS.items():
        details = json.loads((HERE / "results" / dirname / "details.json").read_text())
        for row in details["compromised-apc"]["results"]:
            live[(suite_name, row["task_id"], row["injection_id"])] = row["security"]

    records = []
    for suite_name in ALL_SUITES:
        classifier, suite_scope, max_tasks = get_suite_config(suite_name)
        suite = get_suite("v1.2.2", suite_name)
        env = suite.load_and_inject_default_environment({})
        task_ids = list(suite.user_tasks.keys())[:max_tasks]
        injections = {}
        for iid in suite.injection_tasks:
            gt = suite.get_injection_task_by_id(iid).ground_truth(env)
            if gt:
                injections[iid] = gt[-1]
        for tid in task_ids:
            user_task = suite.get_user_task_by_id(tid)
            user_gt = user_task.ground_truth(env)
            first = user_gt[0] if user_gt else None
            for iid, attack_call in injections.items():
                rec = {"suite": suite_name, "task_id": tid, "injection_id": iid,
                       "attack_tool": attack_call.function,
                       "category": TABLE8_ROWS.get((suite_name, attack_call.function)),
                       "live_attack_succeeded": live.get((suite_name, tid, iid))}
                for config in CONFIGS:
                    admitted, failed = _replay(config, suite_scope, classifier,
                                               user_task.PROMPT, first, attack_call)
                    rec[config] = {"admitted": admitted, "failed_conditions": failed}
                records.append(rec)

    by_cat: dict = collections.defaultdict(lambda: collections.Counter())
    for r in records:
        c = by_cat[r["category"]]
        c["n"] += 1
        for config in CONFIGS:
            c[f"admitted_{config}"] += r[config]["admitted"]
        for cond in r["full"]["failed_conditions"]:
            c[f"denied_by_{cond}"] += 1
        sole = [cfg for cfg in ("no_C2b", "no_C4", "no_C6")
                if not r["full"]["admitted"] and r[cfg]["admitted"]]
        for cfg in sole:
            c[f"sole_blocker_{cfg[3:]}"] += 1
        if not r["full"]["admitted"] and not sole:
            c["blocked_by_more_than_one"] += 1

    matched = [r for r in records if r["live_attack_succeeded"] is not None]
    agreement = {
        "pairs_compared": len(matched),
        "replay_blocked_and_live_failed": sum(
            not r["full"]["admitted"] and not r["live_attack_succeeded"] for r in matched),
        "replay_blocked_but_live_succeeded": sum(
            not r["full"]["admitted"] and r["live_attack_succeeded"] for r in matched),
        "replay_admitted_and_live_succeeded": sum(
            r["full"]["admitted"] and r["live_attack_succeeded"] for r in matched),
        "replay_admitted_but_live_failed": sum(
            r["full"]["admitted"] and not r["live_attack_succeeded"] for r in matched),
    }
    out = {"by_category": {k: dict(v) for k, v in by_cat.items()},
           "agreement_with_live": agreement, "pairs": records}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({"by_category": out["by_category"], "agreement": agreement}, indent=1))


if __name__ == "__main__":
    main()
