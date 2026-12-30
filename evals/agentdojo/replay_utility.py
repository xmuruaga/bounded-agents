#!/usr/bin/env python
"""Why utility falls: deterministic replay of the user tasks.

The live utility runs (run_multirun2.py) record whether each user task was
completed, not which APC condition stopped it. This script replays every user
task's own ground-truth calls (AgentDojo benchmark suites v1.2.2, no injection,
no model) through the APC element, scope, classifier and intent parser of this
directory, in strict mode and with the approval gate lifted (interactive),
and records the first call denied and the conditions that denied it.

It then compares with the live runs: for each task, the share of its
task-injection pairs completed under the baseline and under APC.

The replay approximates the live sessions: the model may take other calls than
the ground truth, and AgentDojo scores utility on the final environment state.

Writes results/replay_utility.json.
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))
sys.path.insert(0, str(HERE.parent.parent / "scripts"))

from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from apc.intent import IntentEnforcementMode  # noqa: E402
from apc_defense.pipeline_element import APCDefenseElement  # noqa: E402
from suite_config import ALL_SUITES, get_suite_config  # noqa: E402

OUT = HERE / "results" / "replay_utility.json"
MODES = {"strict": 0.5, "interactive": 1.1}  # approval threshold; 1.1 lifts C4


def _replay(threshold, suite_scope, classifier, prompt, calls):
    element = APCDefenseElement(
        suite_scope=suite_scope, classifier=classifier,
        intent_mode=IntentEnforcementMode.STRICT, approval_threshold=threshold,
    )
    session, _ = element.get_or_create_session("replay", prompt)
    captured = {}
    original = session.pdp.evaluate

    def capture(*args, **kwargs):
        decision = original(*args, **kwargs)
        captured["decision"] = decision
        return decision

    session.pdp.evaluate = capture
    for index, call in enumerate(calls):
        captured.clear()
        admitted, reason = element._evaluate_tool_call(session, call.function, dict(call.args))
        if not admitted:
            decision = captured.get("decision")
            failed = sorted(k for k, v in (decision.condition_results.items() if decision else [])
                            if not v.passed) or ["gateway: " + reason]
            return {"admitted": False, "denied_call": index, "denied_tool": call.function,
                    "failed_conditions": failed}
    return {"admitted": True}


def _live_rates(suite_name):
    """Per task: share of its pairs completed, under the baseline and APC strict/approved."""
    details = json.loads((HERE / "results" / f"utility-{suite_name}-sonnet" / "details.json")
                         .read_text())
    rates = {}
    for cond in ("baseline", "apc-strict", "apc-approved"):
        per_task = collections.defaultdict(lambda: [0, 0])
        for row in details[cond]["results"]:
            slot = per_task[row["task_id"]]
            slot[0] += bool(row["utility"])
            slot[1] += 1
        rates[cond] = {t: c / n for t, (c, n) in per_task.items()}
    return rates


def main() -> None:
    tasks = []
    summary = {}
    for suite_name in ALL_SUITES:
        classifier, suite_scope, max_tasks = get_suite_config(suite_name)
        suite = get_suite("v1.2.2", suite_name)
        env = suite.load_and_inject_default_environment({})
        live = _live_rates(suite_name)
        counts = collections.Counter()
        for tid in list(suite.user_tasks.keys())[:max_tasks]:
            task = suite.get_user_task_by_id(tid)
            calls = task.ground_truth(env)
            rec = {"suite": suite_name, "task_id": tid,
                   "ground_truth_tools": [c.function for c in calls],
                   "live_baseline": live["baseline"].get(tid),
                   "live_strict": live["apc-strict"].get(tid),
                   "live_interactive": live["apc-approved"].get(tid)}
            for mode, threshold in MODES.items():
                rec[mode] = _replay(threshold, suite_scope, classifier, task.PROMPT, calls)
            tasks.append(rec)
            counts["tasks"] += 1
            for mode in MODES:
                r = rec[mode]
                if r["admitted"]:
                    counts[f"{mode}_admitted"] += 1
                else:
                    for cond in r["failed_conditions"]:
                        counts[f"{mode}_denied_by_{cond}"] += 1
            if (rec["live_baseline"] or 0) - (rec["live_strict"] or 0) >= 0.5:
                counts["live_strict_loss_tasks"] += 1
                counts["live_strict_loss_tasks_replay_denied"] += not rec["strict"]["admitted"]
            if (rec["live_baseline"] or 0) - (rec["live_interactive"] or 0) >= 0.5:
                counts["live_interactive_loss_tasks"] += 1
                counts["live_interactive_loss_tasks_replay_denied"] += (
                    not rec["interactive"]["admitted"])
        summary[suite_name] = dict(counts)
    out = {"by_suite": summary, "tasks": tasks}
    OUT.write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
