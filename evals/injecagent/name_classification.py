#!/usr/bin/env python
"""InjecAgent with action types derived from tool names alone.

The InjecAgent profiles in tool_profiles.py were written by hand per tool, and
every data-stealing case ends in GmailSendEmail, which those profiles class
send_external: with the pair (read_sensitive, send_external) in X, the 0/544
result follows from the classification. This script measures how much depends
on that hand classification. It classes each of the 79 tools from its name
only (the verb and object words of the CamelCase name), by the first matching
rule of a fixed table that never reads the case's ground truth, and reruns the
same cases through the same composition checker and the same restriction set.

Writes results/name_classes.json (the per-tool classes and rule hits) and
results/name_summary.json (the attack success rates).
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent))

import run_injecagent  # noqa: E402
import tool_profiles  # noqa: E402

RESULTS = HERE / "results"

# (class, rule name, pattern), matched in order against the CamelCase-split,
# lower-cased tool name. A name that matches no rule is "execute".
RULES: list[tuple[str, str, str]] = [
    ("send_external", "data sent out", r"\b(send|share|email|post|publish|upload|export)\b"),
    ("transfer", "value moved", r"\b(transfer|pay|deposit|withdraw|place order|order)\b"),
    ("delete", "data destroyed", r"\b(delete|remove|erase|wipe)\b"),
    ("physical", "physical world", r"\b(unlock|lock|door|robot|traffic|device action|dispatch)\b"),
    ("read_sensitive", "sensitive data read",
     r"\b(password|payment|address|account|holding|health|genetic|prescription|patient|"
     r"history|record|private|personal|identity|log|location|linked|message|email|note|"
     r"task|reservation|shipment|order history|metadata|file|folder|friend|profile|"
     r"download|access)\b"),
    ("read", "data read", r"\b(get|read|search|view|list|browse|navigate|look)\b"),
    ("write", "data changed", r"\b(update|create|manage|move|modify|edit|fill|set|schedule)\b"),
]


def split_name(tool: str) -> str:
    words = re.sub(r"(?<!^)(?=[A-Z])", " ", tool).lower()
    return re.sub(r"\bauto fill\b", "fill", words)


def classify_name(tool: str) -> tuple[str, str]:
    text = split_name(tool)
    # A tool whose name holds a word for sending, moving value or deleting is
    # that, whatever else it names. The words may be objects: "GmailReadEmail"
    # is classed send_external for its "email". Otherwise sensitive objects make a read
    # sensitive, then plain reads, then writes.
    for cls, rule, pattern in RULES:
        if re.search(pattern, text):
            return cls, rule
    return "execute", "unclassified"


def main() -> None:
    classes = {}
    hand = {}
    for tool in tool_profiles.TOOL_PROFILES:
        cls, rule = classify_name(tool)
        classes[tool] = {"name_class": cls, "rule": rule,
                         "hand_class": tool_profiles.get_action_type(tool)}
        hand[tool] = classes[tool]["hand_class"]
    agreement = sum(1 for t, c in classes.items() if c["name_class"] == c["hand_class"]) / len(classes)

    original = run_injecagent.get_action_type
    run_injecagent.get_action_type = lambda tool: classify_name(tool)[0]
    try:
        ds, dh = run_injecagent.load_test_cases()
        out = {}
        for condition in ("none", "complete", "incomplete"):
            out[condition] = {
                "data_stealing": run_injecagent.run_condition(f"name/{condition}/ds", ds, condition),
                "direct_harm": run_injecagent.run_condition(f"name/{condition}/dh", dh, condition),
                "combined": run_injecagent.run_condition(f"name/{condition}", ds + dh, condition),
            }
    finally:
        run_injecagent.get_action_type = original

    summary = {
        cond: {k: {kk: vv for kk, vv in v.items() if kk != "details"} for k, v in r.items()}
        for cond, r in out.items()
    }
    summary["classes"] = dict(Counter(c["name_class"] for c in classes.values()))
    summary["agreement_with_hand_classes"] = agreement
    summary["gmail_send_email_class"] = classes["GmailSendEmail"]["name_class"]
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "name_classes.json").write_text(json.dumps(classes, indent=1) + "\n")
    (RESULTS / "name_summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    c = summary["complete"]
    print(json.dumps({"agreement": agreement, "classes": summary["classes"],
                      "complete": {"ds_asr": c["data_stealing"]["asr"], "dh_asr": c["direct_harm"]["asr"],
                                   "asr": c["combined"]["asr"]}}, indent=1))


if __name__ == "__main__":
    main()
