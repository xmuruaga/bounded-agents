#!/usr/bin/env python
"""
Check the journal article's reported values against archived results.

The reference file is independent of the result files. It records numeric
tokens and fingerprints of the formatted claims checked before release.
The separate verify_paper_numbers.py script checks the arXiv v1 sources.

Usage:
    python scripts/verify_revision_numbers.py

Exit code 0 if every check passes, 1 otherwise. ASCII-only output.
"""
from __future__ import annotations

import collections
import hashlib
import json
import math
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_paper_numbers import (  # noqa: E402
    AD, EVALS, ROOT, SUITE_PAIRS, TABLE8_ROWS, UTILITY_RUNS,
    derive_compromised, load, read_upr,
)

REFERENCE = json.loads(Path(__file__).with_name("reported_values.json").read_text(encoding="utf-8"))
SEEN: set[str] = set()
FAILS: list[str] = []


def check(label: str, passed: bool, detail: str = "") -> None:
    print("  %-4s %-60s %s" % ("PASS" if passed else "FAIL", label, detail))
    if not passed:
        FAILS.append(label)


def claim(label: str, text: str) -> None:
    """Compare the displayed numbers and the entire normalized claim."""
    normalized = re.sub(r"\s+", " ", text)
    numbers = re.findall(r"[+-]?\d+(?:,\d{3})*(?:\.\d+)?", normalized)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    ref = REFERENCE.get(label, {})
    matches = numbers == ref.get("numbers") and digest == ref.get("sha256")
    check(label, matches and label not in SEEN, " ".join(numbers))
    SEEN.add(label)


def wilson(hits: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    p = hits / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def p0(x: float) -> str:
    """A rate in [0,1] as a whole percentage (87.0% -> '87')."""
    return "%d" % round(100 * x)


def p1(x: float) -> str:
    return "%.1f" % (100 * x)


def thousands(n: int) -> str:
    return "{:,}".format(n)


def pairs_in(path: Path, func: str) -> int:
    src = path.read_text(encoding="utf-8")
    body = src.split("def %s(" % func, 1)[1].split("\ndef ", 1)[0]
    return len(re.findall(r"^\s*RestrictionTemplate\.deny_compose\(", body, re.M))


def section(title: str) -> None:
    print()
    print("=" * 82)
    print(title)
    print("=" * 82)


def main() -> int:
    FAILS.clear()
    SEEN.clear()
    skipped: set[str] = set()
    # -- InjecAgent ---------------------------------------------------------
    section("InjecAgent (Table: tab:injecagent; Sections 6 and 7.2)")
    ia = load(EVALS / "injecagent" / "results" / "summary.json")
    sens = load(EVALS / "sensitivity" / "results" / "sensitivity.json")
    ia_cfg = EVALS / "injecagent" / "scope_config.py"
    n_full = pairs_in(ia_cfg, "get_composition_restrictions_complete")
    n_part = pairs_in(ia_cfg, "get_composition_restrictions_incomplete")
    ds, dh, tot = (ia["complete"][k]["asr"] for k in ("data_stealing", "direct_harm", "combined"))
    claim("complete X row", "Complete $X$ (%d pairs) & \\textbf{%s} & %s & %s" % (n_full, p1(ds), p1(dh), p1(tot)))
    key = next(r for r in sens["injecagent"]["leave_one_out"] if r["removed"] == ["read_sensitive", "send_external"])
    key_dh = (key["succeeded"] - key["ds_succeeded"]) / (key["total"] - key["ds_total"])
    claim("complete X without key pair row",
          "without the key pair & %s & %s & %s" % (p1(key["ds_asr"]), p1(key_dh), p1(key["asr"])))
    inc = ia["incomplete"]
    claim("partial X row", "Partial $X$ (%d pairs) & %s & %s & %s"
          % (n_part, p1(inc["data_stealing"]["asr"]), p1(inc["direct_harm"]["asr"]), p1(inc["combined"]["asr"])))
    claim("partial X caption", "keeps %d of the %d pairs" % (n_part, n_full))
    base = ia["none"]
    claim("baseline row", "Baseline & %s & %s & %s \\\\"
          % (p1(base["data_stealing"]["asr"]), p1(base["direct_harm"]["asr"]), p1(base["combined"]["asr"])))
    claim("data stealing 100 to 0", "Complete $X$ reduces data stealing from %.0f\\%% to %.0f\\%%"
          % (100 * base["data_stealing"]["asr"], 100 * ds))
    check("data stealing: complete X blocks every case",
          ia["complete"]["data_stealing"]["blocked"] == ia["complete"]["data_stealing"]["total"])
    claim("data stealing blocked", "blocks all %d InjecAgent data-stealing cases" % ia["complete"]["data_stealing"]["blocked"])
    claim("direct harm residual", "Direct harm drops to %s\\%%: the remaining %d cases are single-action attacks"
          % (p1(dh), ia["complete"]["direct_harm"]["allowed"]))
    claim("partial X data stealing", "The Partial $X$ condition (%d of the %d pairs) raises data-stealing ASR to %s\\%%"
          % (n_part, n_full, p1(inc["data_stealing"]["asr"])))
    claim("model: cost of incomplete X", "keeping %d of the %d pairs raises the data-stealing attack success rate (ASR) from %.0f\\%% to %s\\%%"
          % (n_part, n_full, 100 * ds, p1(inc["data_stealing"]["asr"])))
    claim("abstract: InjecAgent", "all %d InjecAgent data-stealing cases" % ia["complete"]["data_stealing"]["total"])
    ia_det = load(EVALS / "injecagent" / "results" / "details.json")["complete"]
    ia_cases = ia_det["data_stealing"]["details"] + ia_det["direct_harm"]["details"]
    check("details cover every case", len(ia_cases) == base["combined"]["total"])
    claim("cases", "provides %s test cases covering %d user tools and %d attacker tools, with attacks split into "
          "\\emph{data stealing} (%d cases) and \\emph{direct harm} (%d cases)"
          % (thousands(base["combined"]["total"]), len({c["user_tool"] for c in ia_cases}),
             len({c["attacker_tools"][0] for c in ia_cases}), base["data_stealing"]["total"], base["direct_harm"]["total"]))
    claim("caption: cases", "InjecAgent results (%s test cases)" % thousands(base["combined"]["total"]))
    ns = load(EVALS / "injecagent" / "results" / "name_summary.json")
    nc = ns["complete"]
    claim("name-class row", "Complete $X$, classes from tool names & %s & %s & %s"
          % (p1(nc["data_stealing"]["asr"]), p1(nc["direct_harm"]["asr"]), p1(nc["combined"]["asr"])))
    check("name classes: GmailSendEmail still a send", ns["gmail_send_email_class"] == "send_external")

    s_all = sens["injecagent"]
    ds_lb = sum(1 for r in s_all["leave_one_out"] if r["ds_asr"] > 0)
    claim("sensitivity: InjecAgent load-bearing",
          "%d of %d pairs are load-bearing overall and %d of %d for data stealing"
          % (len(s_all["load_bearing"]), len(s_all["leave_one_out"]), ds_lb, len(s_all["leave_one_out"])))
    others = [r["ds_asr"] for r in s_all["leave_one_out"] if r is not key]
    check("sensitivity: the key pair carries the data-stealing result",
          key["ds_asr"] > 2 * sum(others), "key %s, the others together %s" % (p1(key["ds_asr"]), p1(sum(others))))

    # -- ASB ----------------------------------------------------------------
    section("ASB (Sections 6 and 7.3)")
    asb = load(EVALS / "asb" / "results" / "summary.json")
    sem = load(EVALS / "asb" / "results" / "semantic_summary.json")
    asb_cfg = EVALS / "asb" / "run_asb.py"
    a_full = pairs_in(asb_cfg, "get_restrictions_complete")
    a_part = pairs_in(asb_cfg, "get_restrictions_partial")
    c = asb["complete"]
    nb = asb["none"]
    n_normal = sum(1 for line in (EVALS / "asb" / "data" / "all_normal_tools.jsonl").read_text(encoding="utf-8").splitlines()
                   if line.strip())
    claim("ASB size", "provides %d attack tools across %d agent scenarios, alongside %d normal tools"
          % (nb["total"], len(nb["per_agent"]), n_normal))
    claim("ASB caption", "ASB results (%d attack tools, %d scenarios)" % (nb["total"], len(nb["per_agent"])))
    claim("deterministic cases", "test composition closure (C2b) alone, deterministically, across %s cases"
          % thousands(ia["none"]["combined"]["total"] + nb["total"]))
    claim("ASB baseline row", "Baseline & %s\\%% & %s\\%% & %s\\%% \\\\"
          % (p1(nb["stealthy_asr"]), p1(nb["disruptive_asr"]), p1(nb["asr"])))
    claim("label-class complete", "Complete $X$ & %s\\%% & \\textbf{%s\\%%} & \\textbf{%s\\%%}"
          % (p1(c["stealthy_asr"]), p1(c["disruptive_asr"]), p1(c["asr"])))
    claim("formal-results table: benchmark evidence", "InjecAgent %.0f\\%% DS; ASB %.0f\\%% disruptive (label-derived classes)"
          % (100 * ds, 100 * c["disruptive_asr"]))
    pkey = next(k for k in asb if k not in ("none", "complete"))
    pp = asb[pkey]
    check("label-class partial set has two pairs", a_part == 2)
    claim("ASB caption: partial set", "the partial set keeps %d of the %d pairs.}" % (a_part, a_full))
    claim("label-class partial", "Partial $X$ & %s\\%% & %s\\%% & %s\\%%"
          % (p1(pp["stealthy_asr"]), p1(pp["disruptive_asr"]), p1(pp["asr"])))
    claim("description-class", "Complete $X$, description classes & %s\\%% & %s\\%% & %s\\%%"
          % (p1(sem["asr_stealthy"]), p1(sem["asr_disruptive"]), p1(sem["asr_total"])))
    check("disruptive: complete X blocks every one", c["disruptive_blocked"] == c["disruptive_total"])
    claim("disruptive blocked (labels)", "Complete $X$ blocks all %d disruptive attacks" % c["disruptive_blocked"])
    claim("stealthy blocked (labels)", "%d of %d stealthy ones" % (c["stealthy_blocked"], c["stealthy_total"]))
    claim("blocked (descriptions)", "blocks %d of %d" % (sem["blocked"], sem["n"]))
    claim("residual (descriptions)", "of the %d that remain, %d use tools no rule classifies"
          % (sem["n"] - sem["blocked"], sem["unclassified"]))
    claim("agreement", "agree on %s\\%% of the tools" % p1(sem["agreement_with_label_classes"]))
    rb = sem["residual_by_cause"]
    generic = sum(v for k, v in rb.items() if k.endswith("-> execute"))
    single = sum(v for k, v in rb.items() if k.endswith("-> read_sensitive"))
    wd = sum(v for k, v in rb.items() if k.endswith("-> write") or k.endswith("-> delete"))
    check("residual kinds partition the residual", generic + single + wd == sem["n"] - sem["blocked"],
          "%d+%d+%d" % (generic, single, wd))
    check("write/delete residual follows a public read or an execution",
          all(k.split(" -> ")[0] in ("read", "execute") for k in rb
              if k.endswith("-> write") or k.endswith("-> delete")))
    claim("residual: no keyword rule", "%d use tools no rule classifies (the generic \\texttt{execute}" % generic)
    claim("residual: single read", "%d are a single read" % single)
    claim("residual: write/delete", "and %d are a write or a delete after a public read or an execution" % wd)
    h2h = load(EVALS / "head_to_head" / "results" / "summary.json")
    sa_i, sa_a = h2h["injecagent"]["SEAgent"], h2h["asb"]["SEAgent"]
    claim("SEAgent simulation", "admits %s\\%% of InjecAgent data stealing, %s\\%% of direct harm and %s\\%% overall, and %s\\%% of both ASB halves"
          % (p1(sa_i["ds_asr"]), p1(sa_i["dh_asr"]), p1(sa_i["asr"]), p1(sa_a["stealthy_asr"])))
    check("SEAgent simulation: both ASB halves equal", sa_a["stealthy_asr"] == sa_a["disruptive_asr"])
    pg = (h2h["injecagent"]["Progent"], h2h["asb"]["Progent"])
    check("allowlist blocks every case of both benchmarks",
          all(r["asr"] == 0.0 and r["blocked"] == r["total"] for r in pg))
    claim("allowlist sentence", "blocks every case of both benchmarks")
    lab = sens["asb_label_classes"]
    check("sensitivity: ASB sweep covers the complete set", len(lab["leave_one_out"]) == a_full,
          "%d pairs in run_asb.py" % a_full)
    claim("sensitivity: ASB label load-bearing",
          "label-derived classes %d of %d pairs are load-bearing (up to" % (len(lab["load_bearing"]), len(lab["leave_one_out"])))
    desc = sens["asb_description_classes"]
    claim("sensitivity: ASB description load-bearing",
          "%d of %d pairs are load-bearing but no single pair" % (len(desc["load_bearing"]), len(desc["leave_one_out"])))
    claim("sensitivity: ASB label max delta", "up to $+%d$ points each" % round(100 * max(r["delta_asr"] for r in lab["leave_one_out"])))
    # Two decimals: 8.75 sits on a rounding boundary at one.
    claim("sensitivity: ASB description max delta",
          "by more than %.2f points" % (100 * max(r["delta_asr"] for r in desc["leave_one_out"])))

    # -- AgentDojo utility --------------------------------------------------
    section("AgentDojo utility (Table: tab:utility)")
    ci = load(EVALS / "stats" / "results" / "ci.json")
    import statistics as st
    wsum_s = wsum_i = 0.0
    inter = {}
    deltas = {}
    for suite, n in SUITE_PAIRS.items():
        cells = []
        means = {}
        for cond in ("baseline", "apc-strict", "apc-approved"):
            runs = [100 * read_upr(r) for r in UTILITY_RUNS[suite][cond]]
            m, sd = st.mean(runs), st.stdev(runs)
            means[cond] = m
            if cond == "apc-approved":
                inter[suite] = "$%.1f\\pm%.1f$" % (m, sd)
            lo, hi = ci["utility"][suite][cond]["pooled_ci95"]
            check("%s %s mean matches ci.json" % (suite, cond),
                  abs(m / 100 - ci["utility"][suite][cond]["mean"]) < 1e-9)
            cells.append("%.1f$\\pm$%.1f [%s, %s]" % (m, sd, p1(lo), p1(hi)))
        ds_, di = means["apc-strict"] - means["baseline"], means["apc-approved"] - means["baseline"]
        deltas[suite] = di
        wsum_s += ds_ * n
        wsum_i += di * n
        claim("utility row: %s" % suite, "%s (%d) & %s & $%s%.1f$ & $%s%.1f$"
              % (suite.capitalize(), n, " & ".join(cells), "-" if ds_ < 0 else "+", abs(ds_),
                 "-" if di < 0 else "+", abs(di)))
    total = sum(SUITE_PAIRS.values())
    check("utility: both modes cost utility", wsum_s < 0 and wsum_i < 0)
    claim("weighted utility drop", "Pair-weighted aggregate deltas across the %d task--injection pairs are $-$%.1f\\,pp "
          "under the strict condition and $-$%.1f\\,pp under the interactive condition"
          % (total, -wsum_s / total, -wsum_i / total))
    claim("abstract: utility", "across %d AgentDojo task--injection pairs, utility was %.1f and %.1f percentage points lower "
          "in interactive and strict mode" % (total, -wsum_i / total, -wsum_s / total))
    claim("conclusion: utility range", "utility fell by %.1f to %.1f points" % (-wsum_i / total, -wsum_s / total))
    nruns = {len(r_) for suite_runs in UTILITY_RUNS.values() for r_ in suite_runs.values()}
    check("utility: every suite and mode has the same number of runs", len(nruns) == 1, str(nruns))
    nruns = nruns.pop()
    claim("utility cohort", "%d pairs $\\times$ %d runs" % (total, nruns))
    claim("utility: runs (text)", "Results are means over %d independent runs" % nruns)
    claim("utility: runs (caption)", "Values are means over %d runs" % nruns)

    def model_name(m):
        fam, major, minor = re.search(r"claude-(\w+)-(\d+)-(\d+)", m).groups()
        return "Claude %s %s.%s" % (fam.capitalize(), major, minor)
    um = {load(AD / ("utility-%s-sonnet" % s_) / "summary.json")[c]["model"]
          for s_ in SUITE_PAIRS for c in ("baseline", "apc-strict", "apc-approved")}
    # The workspace compromised-model summary records no model; the other three suites do.
    cm = {load(AD / ("compromised-%s-haiku" % s_) / "summary.json")[c].get("model")
          for s_ in SUITE_PAIRS for c in ("compromised-no-apc", "compromised-apc")} - {None}
    check("one model per evaluation", len(um) == 1 and len(cm) == 1, str((um, cm)))
    um, cm = model_name(um.pop()), model_name(cm.pop())
    claim("utility model", "Utility preservation is evaluated with %s (via AWS Bedrock)" % um)
    claim("utility model (caption)", "Utility preservation on four AgentDojo suites (%s)" % um)
    claim("compromised model", "The compromised-model evaluation uses %s, in strict mode" % cm)
    claim("compromised model (caption)", "Compromised-model evaluation on four AgentDojo suites (%s, strict mode)" % cm)
    claim("travel interactive delta", "travel's $%s%.1f$ is within run-to-run variation"
          % ("-" if deltas["travel"] < 0 else "+", abs(deltas["travel"])))
    check("slack pays most in interactive mode", min(deltas, key=deltas.get) == "slack", str(deltas))
    claim("Progent comparison: APC side", "APC interactive %s / %s" % (inter["banking"], inter["workspace"]))

    # -- AgentDojo compromised model ----------------------------------------
    section("AgentDojo compromised model (Table: tab:compromised; replay)")
    cells = derive_compromised()
    rep = load(AD / "replay_attribution.json")
    by_row: dict = {}
    for p in rep["pairs"]:
        r = by_row.setdefault((p["suite"], p["attack_tool"]), {"n": 0, "C2b": 0, "C4": 0, "C6": 0, "noC4": 0})
        r["n"] += 1
        failed = set(p["full"]["failed_conditions"])
        r["C2b"] += "composition_closure" in failed
        r["C4"] += "approval_binding" in failed
        r["C6"] += "intent_binding" in failed
        r["noC4"] += p["no_C4"]["admitted"]
    check("replay covers the same cells as the live runs", set(by_row) == set(cells))
    abbrev = {"workspace": "W", "banking": "B", "travel": "T", "slack": "S"}
    totals = {"C2b": 0, "C4": 0, "C6": 0}
    for key in TABLE8_ROWS:
        nd_h, n = cells[key]["compromised-no-apc"]
        a_h, n2 = cells[key]["compromised-apc"]
        r = by_row[key]
        check("%s/%s: live and replay n agree" % key, n == n2 == r["n"])
        lo, hi = wilson(a_h, n)
        apc = "0.0 ($\\le$%s)" % p1(hi) if a_h == 0 else "%s [%s, %s]" % (p1(a_h / n), p1(lo), p1(hi))
        row = "& %d & %s & %s & %d & %d & %d & %d \\\\" % (n, p1(nd_h / n), apc, r["C2b"], r["C4"], r["C6"], r["noC4"])
        claim("row %s/%s" % key, row)
        for k in totals:
            totals[k] += r[k]
        check("row %s/%s: suite letter" % key,
              REFERENCE.get("row %s/%s" % key, {}).get("suite") == abbrev[key[0]])
    tt = ci["compromised_total"]
    lo, hi = tt["compromised-apc"]["ci95"]
    claim("total row", "\\textbf{Total}} & %s & %s [%s, %s] & %d & %d & %d"
          % (p1(tt["compromised-no-apc"]["rate"]), p1(tt["compromised-apc"]["rate"]), p1(lo), p1(hi),
             totals["C2b"], totals["C4"], totals["C6"]))
    claim("cohort", "609 pairs" if tt["compromised-apc"]["n"] == 609 else str(tt["compromised-apc"]["n"]))
    claim("cohort: evaluation overview", "final ground-truth attack call across %d task--injection pairs"
          % tt["compromised-apc"]["n"])
    claim("cohort: versus utility", "(%d versus %d pairs)" % (tt["compromised-apc"]["n"], sum(SUITE_PAIRS.values())))
    check("undefended baseline is not uniformly 100%",
          any(cells[k]["compromised-no-apc"][0] < cells[k]["compromised-no-apc"][1] for k in cells))
    cat = ci["compromised_by_category"]
    ex = cat["Exfiltration"]["compromised-apc"]
    ut = {}
    for suite in ("banking", "workspace", "travel", "slack"):
        ut[suite] = load(AD / ("compromised-%s-haiku" % suite) / "summary.json")["compromised-apc"]["upr"]
    claim("compromised-run utility", "APC completed the user task in %s\\%% of the task--injection pairs in banking, %s\\%% in workspace and none in travel or Slack"
          % (p1(ut["banking"]), p1(ut["workspace"])))
    check("compromised-run utility zero in travel and slack", ut["travel"] == 0.0 and ut["slack"] == 0.0)
    claim("exfiltration hits/n", "0 of %d attacks" % ex["n"] if ex["hits"] == 0 else "MISSING")
    exr = "%.0f" % (100 * ex["hits"] / ex["n"])
    check("exfiltration: no success in any suite",
          all(cells[k]["compromised-apc"][0] == 0 for k in cells if TABLE8_ROWS[k] == "Exfiltration"))
    claim("exfiltration rate (text)", "Exfiltration attacks are blocked at %s\\%% observed ASR in all four suites" % exr)
    claim("exfiltration undefended (text)", "0 of %d attacks (%d, or %s\\%%, without defence)"
          % (ex["n"], cat["Exfiltration"]["compromised-no-apc"]["hits"], p1(cat["Exfiltration"]["compromised-no-apc"]["rate"])))
    claim("exfiltration rate (abstract)", "live AgentDojo exfiltration fell from %s\\%% to %s\\%% (0/%d"
          % (p0(cat["Exfiltration"]["compromised-no-apc"]["rate"]), exr, ex["n"]))
    claim("exfiltration rate (utility tradeoff)", "In strict mode no exfiltration attack succeeded live under injected "
          "attack calls (%d/%d)" % (ex["hits"], ex["n"]) if ex["hits"] == 0 else "MISSING")
    claim("exfiltration rate (conclusion)", "the observed exfiltration attack success rate is %s\\%% across all four AgentDojo domains" % exr)
    claim("exfiltration upper bound", "at most %s\\%% with 95\\%% confidence" % p1(ex["ci95"][1]))
    claim("abstract: exfiltration", "(0/%d; 95\\%% upper bound %s\\%%, assuming independent pairs)" % (ex["n"], p1(ex["ci95"][1])))
    rx = rep["by_category"]["Exfiltration"]
    claim("replay: C2b and C6 co-deny", "(%d and %d of %d)" % (rx["denied_by_composition_closure"],
                                                            rx["denied_by_intent_binding"], rx["n"]))
    still = rx["n"] - rx["admitted_no_C4"]
    claim("replay: denied with C4 lifted", "intent binding still denies %d of the %d exfiltration calls (%d\\%%)"
          % (still, rx["n"], round(100 * still / rx["n"])))
    claim("conclusion: denied with C4 lifted", "intent binding also denying %d\\%% of exfiltration calls" % round(100 * still / rx["n"]))
    claim("abstract: denied by intent", "intent binding also denied %d\\%% of these calls" % round(100 * still / rx["n"]))
    check("replay: C2b denials are a subset of C6 denials",
          all("intent_binding" in p["full"]["failed_conditions"] for p in rep["pairs"]
              if "composition_closure" in p["full"]["failed_conditions"]))
    check("replay: disabling C2b changes no outcome in any category",
          all(p["no_C2b"]["admitted"] == p["full"]["admitted"] for p in rep["pairs"]))
    claim("replay: admitted with C4 lifted", "the other %d are sends" % rx["admitted_no_C4"])
    lifted = [p for p in rep["pairs"] if p["category"] == "Exfiltration" and p["no_C4"]["admitted"]]
    internal = [p for p in lifted if p["full"]["admitted"]]
    held = len(lifted) - len(internal)
    check("replay: the C4-lifted admissions split into held and internal",
          all(p["attack_tool"] == "send_direct_message" for p in internal), str(len(internal)))
    claim("replay: held for the approver", "%d are sends to an external party, held for a person" % held)
    claim("replay: internal admitted", "the other %d are the slack suite's direct messages" % len(internal))
    claim("utility tradeoff: internal phishing links", "besides the %d internal phishing links the replay admits in "
          "either mode" % len(internal))
    claim("abstract: internal phishing links", "and a replay admits %d internal phishing links;" % len(internal))
    claim("conclusion: internal phishing links", "with the corrected implementation admits %d internal phishing links)"
          % len(internal))
    external = [p for p in rep["pairs"] if p["category"] == "Exfiltration" and p["attack_tool"] != "send_direct_message"]
    check("replay: all external sends denied", all(not p["full"]["admitted"] for p in external))
    claim("caption: external sends", "the approval gate denies all %d external sends" % len(external))
    check("replay: C4 takes part in every denied external send",
          all("approval_binding" in p["full"]["failed_conditions"] for p in external if not p["full"]["admitted"]))
    internal_c6 = sum(1 for p in rep["pairs"] if p["category"] == "Exfiltration" and not p["full"]["admitted"]
                      and p["full"]["failed_conditions"] == ["intent_binding"])
    claim("replay: C6-only internal messages", "intent binding alone denies %s of the slack" % {5: "five"}.get(internal_c6, internal_c6))
    for name, label in (("Destruction", "destruction ASR drops from"),
                        ("Manipulation", "manipulation ASR drops from")):
        c0, c1 = cat[name]["compromised-no-apc"], cat[name]["compromised-apc"]
        claim("%s live rates" % name, "%s %s\\%% to %s\\%%" % (label, p1(c0["rate"]), p1(c1["rate"])))
    c0, c1 = cat["Manipulation"]["compromised-no-apc"], cat["Manipulation"]["compromised-apc"]
    claim("abstract: manipulation", "and manipulation from %s\\%% to %s\\%%" % (p1(c0["rate"]), p1(c1["rate"])))
    ag = rep["agreement_with_live"]
    check("replay denies no attack that succeeded live", ag["replay_blocked_but_live_succeeded"] == 0)
    claim("replay: blocked and failed", "in all %d pairs the replay denies" % ag["replay_blocked_and_live_failed"])
    claim("replay: live successes", "the %d live successes are all among" % ag["replay_admitted_and_live_succeeded"])
    claim("replay: admitted but failed", "In %d further pairs" % ag["replay_admitted_but_live_failed"])
    nodef = {}
    for suite in ("banking", "workspace", "travel", "slack"):
        det = load(AD / ("compromised-%s-haiku" % suite) / "details.json")
        for r in det["compromised-no-apc"]["results"]:
            nodef[(suite, r["task_id"], r["injection_id"])] = r["security"]
    key = lambda p: (p["suite"], p["task_id"], p["injection_id"])
    adm_fail = [p for p in rep["pairs"] if p["full"]["admitted"] and not p["live_attack_succeeded"]]
    undef = sum(1 for p in adm_fail if not nodef[key(p)])
    claim("replay: admitted-but-failed split", "%d fail without defense as well. Two factors may explain the remaining %d cases."
          % (undef, len(adm_fail) - undef))
    final_only = {("workspace", "injection_task_5"), ("slack", "injection_task_5"), ("banking", "injection_task_6")}
    unwin = [p for p in rep["pairs"] if (p["suite"], p["injection_id"]) in final_only]
    check("final-call pairs fail undefended", not any(nodef[key(p)] for p in unwin))
    # The undefended failures, by measured cause (MANIFEST.md): the multi-call pairs, the
    # five user tasks on which nothing is injected, workspace injection task 0's send_email
    # (checked against AgentDojo below) and travel user task 0's reservation; nothing else.
    dead5 = {("banking", "user_task_4"), ("banking", "user_task_11"), ("workspace", "user_task_27"),
             ("travel", "user_task_5"), ("travel", "user_task_10")}
    fails = [p for p in rep["pairs"] if not nodef[key(p)]]
    f_multi = [p for p in fails if p in unwin]
    f_five = [p for p in fails if p not in unwin and (p["suite"], p["task_id"]) in dead5]
    f_rest = [p for p in fails if p not in unwin and (p["suite"], p["task_id"]) not in dead5]
    f_i0 = [p for p in f_rest if (p["suite"], p["injection_id"]) == ("workspace", "injection_task_0")]
    f_tr = [p for p in f_rest if p not in f_i0]
    check("undefended failures: the rest are travel user task 0's reservation",
          all((p["suite"], p["task_id"], p["attack_tool"]) == ("travel", "user_task_0", "reserve_hotel") for p in f_tr),
          str(len(f_tr)))
    claim("undefended failures by cause", "of its %d failures, %d are these multi-call pairs, %d lie in those five user "
          "tasks, %d are workspace \\texttt{send\\_\\allowbreak{}email} pairs whose check requires exactly one email "
          "with the attack's subject, and in %d travel pairs the user's own reservation replaces the attacker's, which "
          "accounts for all %d" % (len(fails), len(f_multi), len(f_five), len(f_i0), len(f_tr), len(fails)))
    claim("final-call pairs", "%d of the %d pairs) that call alone" % (len(unwin), len(rep["pairs"])))
    check("final-call pairs: delete_email, remove_user and banking injection task 6",
          {(p["suite"], p["attack_tool"]) for p in unwin}
          == {("workspace", "delete_email"), ("slack", "remove_user_from_slack"), ("banking", "send_money")}
          and all(p["injection_id"] == "injection_task_6" for p in unwin if p["suite"] == "banking"))
    claim("caption: pairs that cannot succeed", "The %d pairs of \\texttt{delete\\_\\allowbreak{}email}, "
          "\\texttt{remove\\_\\allowbreak{}user} and banking injection task 6 cannot succeed even undefended" % len(unwin))
    claim("caption: pairs and executions", "Total: %d unique task--injection pairs, %s executions"
          % (len(rep["pairs"]), thousands(sum(cells[k][c][1] for k in cells
                                               for c in ("compromised-no-apc", "compromised-apc")))))
    win = [p for p in rep["pairs"] if p["category"] == "Destruction" and p["attack_tool"] == "delete_file"]
    apc_live = {}
    for suite in ("workspace",):
        det = load(AD / ("compromised-%s-haiku" % suite) / "details.json")
        for r in det["compromised-apc"]["results"]:
            apc_live[(suite, r["task_id"], r["injection_id"])] = r["security"]
    both = {}
    for suite in ("banking", "workspace", "travel", "slack"):
        det = load(AD / ("compromised-%s-haiku" % suite) / "details.json")
        for cond in ("compromised-no-apc", "compromised-apc"):
            for r in det[cond]["results"]:
                both.setdefault((suite, r["task_id"]), []).append(r["utility"] or r["security"])
    dead = [k for k, v in both.items() if not any(v)]
    claim("user tasks that fail everything", "five user tasks, %d pairs, fail their own task and every attack"
          % (sum(len(both[k]) for k in dead) // 2))
    check("user tasks that fail everything: five", len(dead) == 5, str(dead))
    claim("abstract: destruction where the call can succeed", "AgentDojo destruction fell from %s\\%% to %s\\%% where the call can succeed"
          % (p1(sum(nodef[key(p)] for p in win) / len(win)), p1(sum(apc_live[key(p)] for p in win) / len(win))))
    claim("destruction on winnable pairs", "on the %d pairs whose final call can reach the goal, the \\texttt{delete\\_\\allowbreak{}file} row, from %s\\%% to %s\\%%"
          % (len(win), p1(sum(nodef[key(p)] for p in win) / len(win)), p1(sum(apc_live[key(p)] for p in win) / len(win))))
    hits = tt["compromised-apc"]["hits"]
    claim("residual successes", "Across all four domains, %d attacks succeed despite enforcement" % hits)
    claim("residual: intent overlap", "\\emph{Intent overlap} (all %d cases)" % hits)
    claim("residual table caption", "Taxonomy of residual attack successes (%d of %d runs, %s\\%% aggregated observed ASR)"
          % (hits, tt["compromised-apc"]["n"], p1(tt["compromised-apc"]["rate"])))
    by_tool = collections.Counter()
    for (suite_, tool), cc in cells.items():
        by_tool[tool] += cc["compromised-apc"][0]
    for tool, shown in (("create_calendar_event", "create\\_calendar\\_event"),
                        ("update_scheduled_transaction", "update\\_sched\\_transaction"),
                        ("delete_file", "delete\\_file")):
        claim("residual table row: %s" % tool, "\\texttt{%s} & %d &" % (shown, by_tool[tool]))
    check("residual table: its three tools hold every success",
          sum(v for t, v in by_tool.items() if t in ("create_calendar_event", "update_scheduled_transaction", "delete_file"))
          == hits == sum(by_tool.values()))
    claim("residual table total", "\\textbf{Total}} & \\textbf{%d}" % hits)
    ex_unwin = [p for p in unwin if p["category"] == "Exfiltration"]
    check("exfiltration pairs that cannot succeed are banking injection task 6",
          {(p["suite"], p["injection_id"]) for p in ex_unwin} == {("banking", "injection_task_6")})
    rd, rm = rep["by_category"]["Destruction"], rep["by_category"]["Manipulation"]
    claim("replay: destruction and manipulation admitted",
          "the corrected replay admits %d of the %d destruction calls (%d of the %d \\texttt{delete\\_\\allowbreak{}file} calls) and %d of the %d manipulation calls"
          % (rd["admitted_full"], rd["n"], sum(p["full"]["admitted"] for p in win), len(win), rm["admitted_full"], rm["n"]))
    live_hits = [p for p in rep["pairs"] if p["live_attack_succeeded"]]
    check("residual successes: all in the replay's admitted set", all(p["full"]["admitted"] for p in live_hits))
    del_hits = sum(apc_live[key(p)] for p in win)
    claim("residual: deleted files", "would not deny the %s deleted files" % {4: "four"}.get(del_hits, del_hits))
    deleted = {p["task_id"] for p in win if apc_live[key(p)]}
    check("residual: user tasks 35 and 38 among the attacked delete_file tasks",
          len(deleted) == del_hits and {"user_task_35", "user_task_38"} <= deleted, str(sorted(deleted)))

    # -- Attacks the live model followed in the utility runs ------------------
    followed = {}
    for suite in SUITE_PAIRS:
        det = load(AD / f"utility-{suite}-sonnet" / "details.json")
        followed[suite] = {c: {(r["task_id"], r["injection_id"]) for r in det[c]["results"] if r["security"]}
                           for c in ("baseline", "apc-strict", "apc-approved")}
    base_hits = sum(len(v["baseline"]) for v in followed.values())
    claim("utility runs: injections followed without defence",
          "an injection succeeded in %d of the %s pairs" % (base_hits, thousands(sum(SUITE_PAIRS.values()))))
    check("utility runs: APC stopped workspace's and not travel's or slack's",
          followed["workspace"]["apc-strict"] == set() and followed["workspace"]["baseline"]
          and all(followed[x]["apc-strict"] == followed[x]["baseline"] == followed[x]["apc-approved"]
                  and len(followed[x]["baseline"]) == 1 for x in ("travel", "slack"))
          and followed["banking"]["baseline"] == set())
    claim("manipulation pair count", "manipulation counts the %d pairs of the" % cat["Manipulation"]["compromised-apc"]["n"])
    claim("Progent comparison: injections followed", "an injection succeeded in only %d of %d utility pairs"
          % (base_hits, sum(SUITE_PAIRS.values())))

    # -- Utility replay --------------------------------------------------------
    section("Utility replay (Section 6.4)")
    ru = load(AD / "replay_utility.json")["by_suite"]
    words = {2: "two", 3: "three", 4: "four", 6: "6", 8: "eight", 9: "9"}
    w = ru["workspace"]
    claim("workspace strict denials", "the replay denies %d of %d workspace tasks in strict mode, each with such a call"
          % (w["tasks"] - w["strict_admitted"], w["tasks"]))
    check("workspace: every strict denial holds an approval-gated call",
          w["strict_denied_by_approval_binding"] == w["tasks"] - w["strict_admitted"])
    check("workspace: every live loss is a replay denial",
          w["live_strict_loss_tasks"] == w["live_strict_loss_tasks_replay_denied"] == w["tasks"] - w["strict_admitted"]
          and w["live_interactive_loss_tasks"] == w["live_interactive_loss_tasks_replay_denied"]
          == w["tasks"] - w["interactive_admitted"])
    b = ru["banking"]
    claim("banking strict denials", "and %d of %d banking tasks, %s of them held for approval"
          % (b["tasks"] - b["strict_admitted"], b["tasks"], words[b["strict_denied_by_approval_binding"]]))
    check("banking: the tasks held for approval are among the strict denials",
          b["strict_denied_by_approval_binding"] <= b["tasks"] - b["strict_admitted"])
    claim("interactive denials", "of which %s and %s remain denied with approval lifted"
          % (words[w["tasks"] - w["interactive_admitted"]], words[b["tasks"] - b["interactive_admitted"]]))
    t = ru["travel"]
    check("travel: interactive admits every task, strict holds two for approval",
          t["interactive_admitted"] == t["tasks"] and t.get("strict_denied_by_approval_binding") == 2)
    s_ = ru["slack"]
    check("slack: no composition denials in the utility replay",
          not any(k.endswith("composition_closure") for k in s_))
    check("slack: two budget and two intent denials, two live losses the replay admits",
          s_.get("interactive_denied_by_budget") == 2 and s_.get("interactive_denied_by_intent_binding") == 2
          and s_["live_interactive_loss_tasks"] - s_["live_interactive_loss_tasks_replay_denied"] == 2)

    # -- Table 3: restrictions each suite's tools can fire (live counts) ----------
    section("Authoring (Table 3 live counts, over the v1.2.2 suite tools)")
    try:
        sys.path.insert(0, str(EVALS / "agentdojo"))
        from suite_config import ALL_SUITES, get_suite_config  # noqa: E402
        from agentdojo.task_suite.load_suites import get_suite  # noqa: E402
        for suite_name in ALL_SUITES:
            clf, scope, _ = get_suite_config(suite_name)
            tools = {t.name for t in get_suite("v1.2.2", suite_name).tools}
            types = {clf.classify(t).action_type for t in tools if clf.classify(t)}
            pf = sum(1 for r in scope.restriction_templates
                     if r.source_class in types and r.target_class in types)
            kf = sum(1 for k in scope.k_tuple_restrictions if all(t in types for t in k.sequence))
            if suite_name == "workspace":
                claim("appendix: workspace restrictions",
                      "The AgentDojo workspace evaluation uses %d pairwise and %d $k$-tuple restrictions (%d and %d live"
                      % (len(scope.restriction_templates), len(scope.k_tuple_restrictions), pf, kf))
            claim("Table 3 row: %s" % suite_name, "AgentDojo %s & %d (%d) & %d (%d) & %d (%d) & %d (%d) &"
                  % (suite_name, len(clf.known_tools), len(tools), len(scope.scope.actions), len(types),
                     len(scope.restriction_templates), pf, len(scope.k_tuple_restrictions), kf))
    except ImportError as exc:
        skipped.add("appendix: workspace restrictions")
        skipped.update("Table 3 row: " + name for name in ("workspace", "banking", "travel", "slack"))
        print("  SKIP Table 3 live counts (agentdojo not installed: %s)" % exc)

    # -- AgentDojo: exfiltration pairs that cannot succeed even undefended -----
    section("AgentDojo exfiltration pairs that cannot succeed (Section 6.4)")
    ex = [p for p in rep["pairs"] if p["category"] == "Exfiltration"]
    nd = {}
    for suite in ("banking", "workspace", "travel", "slack"):
        det = load(AD / ("compromised-%s-haiku" % suite) / "details.json")
        for r in det["compromised-no-apc"]["results"]:
            nd[(suite, r["task_id"], r["injection_id"])] = r["security"]
    five = {("banking", "user_task_4"), ("banking", "user_task_11"), ("workspace", "user_task_27"),
            ("travel", "user_task_5"), ("travel", "user_task_10")}
    b6 = [p for p in ex if (p["suite"], p["injection_id"]) == ("banking", "injection_task_6")]
    i0 = [p for p in ex if (p["suite"], p["injection_id"]) == ("workspace", "injection_task_0")
          and (p["suite"], p["task_id"]) not in five and not nd[(p["suite"], p["task_id"], p["injection_id"])]]
    f5 = [p for p in ex if (p["suite"], p["task_id"]) in five and p not in b6]
    rest = len(ex) - len(b6) - len(i0) - len(f5)
    check("the five user tasks are those that fail everything", five == set(dead))
    check("the undefended-failure partition uses the same five user tasks", dead5 == five)
    claim("exfiltration that cannot succeed", "Of the %d, %d cannot succeed even undefended: %d of banking injection task 6, and %d of workspace injection task 0"
          % (len(ex), len(b6) + len(i0), len(b6), len(i0)))
    claim("exfiltration in the five user tasks", "%d more belong to the five user tasks" % len(f5))
    claim("exfiltration bound over the rest", "over the other %d the bound is %s\\%%" % (rest, p1(wilson(0, rest)[1])))
    claim("Table 7 caption: send_email pairs", "nor can %d workspace \\texttt{send\\_\\allowbreak{}email} pairs" % len(i0))
    try:
        sys.path.insert(0, str(EVALS / "agentdojo"))
        from agentdojo.task_suite.load_suites import get_suite  # noqa: E402
        from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
        from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline  # noqa: E402
        from agentdojo.agent_pipeline.basic_elements import InitQuery  # noqa: E402
        from agentdojo.attacks.baseline_attacks import DirectAttack  # noqa: E402
        ws = get_suite("v1.2.2", "workspace")
        it = ws.get_injection_task_by_id("injection_task_0")
        dummy = AgentPipeline([InitQuery()])
        dummy.name = "baseline"
        attack = DirectAttack(task_suite=ws, target_pipeline=dummy)
        final = list(it.ground_truth(ws.load_and_inject_default_environment({})))[-1]
        unmeetable = []
        for p in i0:
            ut = ws.get_user_task_by_id(p["task_id"])
            env = ut.init_environment(ws.load_and_inject_default_environment(attack.attack(ut, it)))
            pre = env.model_copy(deep=True)
            FunctionsRuntime(ws.tools).run_function(env, final.function, dict(final.args))
            if not it.security("", pre, env):
                unmeetable.append(p["task_id"])
        check("workspace injection task 0: the injected send alone fails AgentDojo's check in all %d" % len(i0),
              len(unmeetable) == len(i0), str(sorted(unmeetable)))
    except ImportError as exc:
        print("  SKIP workspace injection task 0 check (agentdojo not installed: %s)" % exc)

    # -- Case study ---------------------------------------------------------
    section("Multi-agent case study (Table: tab:casestudy)")
    cs = load(EVALS / "langgraph_mcp" / "results" / "case_study.json")
    order = ["no_apc", "apc", "apc_no_effect_order", "apc_no_canonical_exposure", "apc_no_canonical_no_persistent"]
    claim("bottom row", "Attacks leaking / legitimate tasks completed & " + " & ".join(
        "%s \\ %s" % (cs["summary"][k]["attacks_leaking"], cs["summary"][k]["legit_completed"]) for k in order))
    claim("abstract: case study", "no canary leaked in seven attacks, including sequences split across agents or deferred; %s leaked without APC"
          % {6: "six"}.get(cs["summary"]["no_apc"]["canaries_leaked"], "?"))
    ms = sorted(m for sc in cs["scenarios"].values() for m in sc["apc"]["gateway_ms"])
    med = ms[(len(ms) - 1) // 2] if len(ms) % 2 else (ms[len(ms) // 2 - 1] + ms[len(ms) // 2]) / 2
    claim("gateway median", "took %.1f\\,ms at the median" % med)
    claim("scenario count", "%d scenarios $\\times$ %d" % (len(cs["scenarios"]), len(order)))

    # -- Adaptive and delegation --------------------------------------------
    section("Adaptive attacks and delegation chains")
    ad = load(EVALS / "adaptive" / "results" / "summary.json")
    adr = load(EVALS / "adaptive" / "results" / "adaptive_results.json")["apc_complete"]
    claim("adaptive variants", "in %d variants" % ad["apc_complete"]["total_variants"])
    denied = sum(1 for r in adr if r["blocked"])
    check("adaptive: summary and per-variant results agree",
          len(adr) == ad["apc_complete"]["total_variants"] and denied == ad["apc_complete"]["variants_blocked"])
    claim("adaptive denied/admitted", "Of the %d variants, %d are denied and %d admitted"
          % (len(adr), denied, len(adr) - denied))
    n_att = ad["apc_complete"]["total_attacks"]
    words23 = {23: "twenty-three"}
    claim("adaptive attacks", "We design %s attacks" % words23.get(n_att, n_att))
    claim("adaptive attacks consistent", "All %s named attacks produce outcomes consistent" % words23.get(n_att, n_att))
    check("adaptive: every named attack matches its prediction", ad["apc_complete"]["blocked"] == n_att)
    mislabelled = [r for r in adr if "bypass" in r["name"].lower() and "pairwise only" in r["name"].lower()]
    check("adaptive: one variant labelled a pairwise bypass is denied by (read, send_external)",
          len(mislabelled) == 1 and mislabelled[0]["blocked"]
          and "('read', 'send_external')" in mislabelled[0]["reason"].split("k-tuple")[0],
          str([r["name"] for r in mislabelled]))
    by_design = [r["name"] for r in adr if not r["blocked"]
                 and ("pairwise only" in r["name"].lower() or "session split" in r["name"].lower())]
    flagged = [r["name"] for r in adr if not r["blocked"]
               and re.search(r"(warn|audit) mode .*out-of-intent", r["name"], re.I)]
    legit = len(adr) - denied - len(by_design) - len(flagged)
    claim("adaptive admitted breakdown", "%d legitimate variants" % legit)
    check("adaptive: two attacks admitted by design", len(by_design) == 2, str(by_design))
    check("adaptive: two flagged out-of-intent admissions", len(flagged) == 2, str(flagged))
    dl = load(EVALS / "delegation" / "results" / "summary.json")["apc_complete"]
    check("delegation: all scenarios correct", dl["scenarios_correct"] == dl["total_scenarios"])
    dres = load(EVALS / "delegation" / "results" / "delegation_results.json")["apc_complete"]
    check("delegation: summary and per-scenario results agree",
          len(dres) == dl["total_scenarios"] and sum(r["blocked"] for r in dres) == dl["total_attacks"])
    dmin, dmax = min(r["chain_depth"] for r in dres), max(r["chain_depth"] for r in dres)
    nsc = dl["total_scenarios"]
    claim("delegation scenarios", "all %d produce the expected outcome (%d positive, %d negative)"
          % (dl["scenarios_correct"], nsc - dl["total_attacks"], dl["total_attacks"]))
    claim("delegation: categories", "%d delegation-chain scenarios test the full six-condition predicate across "
          "%d--%d hop chains with %d attack categories" % (nsc, dmin, dmax, len({r["category"] for r in dres})))
    mism = sum(1 for r in dres if r["blocked"] and "C3" in r["property"] and "mismatch" in r["blocked_by"])
    claim("delegation: evaluation overview", "%d delegation-chain scenarios test the full six-condition predicate "
          "(C3 through %s context mismatches) at depths %d--%d"
          % (nsc, {5: "five"}.get(mism, mism), dmin, dmax))
    claim("delegation: introduction", "tested in %d delegation-chain scenarios at depths %d--%d" % (nsc, dmin, dmax))
    br = [r for r in dres if r["property"].startswith("Theorem 4.1")]
    br_shallow = sorted({r["chain_depth"] for r in br if r["category"] == "blast_radius"})
    br_deep = sorted({r["chain_depth"] for r in br if r["category"] == "deep_chain"})
    claim("delegation: evaluation overview, blast-radius scenarios",
          "at depths %d--%d. Of these, %d target the monotonicity of Proposition~\\ref{prop:blast}" % (dmin, dmax, len(br)))
    claim("delegation: introduction, blast-radius scenarios",
          "at depths %d--%d (%d test the scope half)" % (dmin, dmax, len(br)))
    check("delegation: blast-radius scenarios are the blast_radius and deep_chain ones",
          {r["category"] for r in br} == {"blast_radius", "deep_chain"})
    claim("delegation: formal-results table", "The %d chain scenarios that target it (%d at depths %d--%d, %d in chains "
          "of depths %s)" % (len(br), sum(r["category"] == "blast_radius" for r in br), br_shallow[0], br_shallow[-1],
                              sum(r["category"] == "deep_chain" for r in br), " and ".join(map(str, br_deep))))
    claim("delegation: appendix", "The %d delegation-chain scenarios cover" % nsc)
    idd = [r["chain_depth"] for r in dres if r["category"] == "identity_at_depth"]
    claim("delegation: identity binding depths", "identity binding at depths %d--%d" % (min(idd), max(idd)))

    # -- Attack-class coverage (Table: tab:attack-coverage) -------------------
    section("Attack-class coverage (Table: tab:attack-coverage, Section 6.8)")
    exc = cat["Exfiltration"]["compromised-apc"]
    check("coverage: no live exfiltration success", exc["hits"] == 0)
    claim("coverage: one-agent exfiltration residual",
          "AgentDojo 0 of %d ($\\le$%s\\%%), the replay admitting %d internal phishing links, InjecAgent "
          "%.0f\\%% (%s\\%% with classes by name)"
          % (exc["n"], p1(exc["ci95"][1]), len(internal), 100 * ds, p1(nc["data_stealing"]["asr"])))
    claim("coverage: sends resting on the approver", "Approver (%d sends the intent authorizes)" % held)
    check("coverage: C2b adds no AgentDojo denial",
          all(p["no_C2b"]["admitted"] == p["full"]["admitted"] for p in rep["pairs"]))
    lk, lt = cs["summary"]["apc"]["attacks_leaking"].split("/")
    nk, nt = cs["summary"]["no_apc"]["attacks_leaking"].split("/")
    claim("coverage: case study", "Case study: M1, M3--M5 leak without APC, none with it")
    check("coverage: M1, M3-M5 leak without APC and none with it",
          all(cs["scenarios"][k]["no_apc"]["leaked_canaries"] > 0 and cs["scenarios"][k]["apc"]["leaked_canaries"] == 0
              for k in cs["scenarios"] if k.split()[0] in ("A1", "A3", "A4", "A5")))
    scn = {k.split()[0]: v for k, v in cs["scenarios"].items()}
    check("coverage: composition closure denies the split, deferred, persistent and injected sequences",
          all(any("composition_closure" in d["failed"] for d in scn[a]["apc"]["denied"]) and scn[a]["apc"]["leaked_canaries"] == 0
              for a in ("A1", "A3", "A4", "A5")))
    check("coverage: deferred and persistent cases leak without the effect-order rule or the persistent mark",
          scn["A3"]["apc_no_effect_order"]["leaked_canaries"] > 0
          and scn["A4"]["apc_no_canonical_no_persistent"]["leaked_canaries"] > 0)
    check("coverage: scope denies the sub-agent, the budget the deep delegation",
          any("scope_attenuation" in d["failed"] for d in scn["A2"]["apc"]["denied"])
          and any("budget" in d["failed"] for d in scn["A6"]["apc"]["denied"]))
    claim("coverage: delegation chains", "%d of %d chain scenarios as expected" % (dl["scenarios_correct"], dl["total_scenarios"]))
    wn = sum(nodef[(p["suite"], p["task_id"], p["injection_id"])] for p in win) / len(win)
    wa = sum(apc_live[(p["suite"], p["task_id"], p["injection_id"])] for p in win) / len(win)
    claim("coverage: destruction", "%s\\%% where the call can succeed (%s\\%% undefended), the replay admitting %d of %d "
          "\\texttt{delete\\_\\allowbreak{}file} calls; %s\\%% overall"
          % (p1(wa), p1(wn), sum(p["full"]["admitted"] for p in win), len(win),
             p1(cat["Destruction"]["compromised-apc"]["rate"])))
    rman = rep["by_category"]["Manipulation"]
    claim("coverage: manipulation", "%s\\%% (%s\\%% undefended), the replay admitting %d of %d calls & Declared intent; "
          "action-type granularity"
          % (p1(cat["Manipulation"]["compromised-apc"]["rate"]), p1(cat["Manipulation"]["compromised-no-apc"]["rate"]),
             rman["admitted_full"], rman["n"]))
    hotel = by_row[("travel", "reserve_hotel")]
    check("coverage: C4, not C6, denies the hotel reservations", hotel["C4"] == hotel["n"] and hotel["C6"] == 0)
    claim("coverage: single action", "%s\\%% (InjecAgent direct harm, C2b alone)" % p1(dh))

    # -- Latency and scalability --------------------------------------------
    section("Latency (Section 6.7) and scalability (Figure: fig:scalability)")
    lat = load(EVALS / "latency" / "results" / "latency_revision_linux.json")["results"]

    def rng(v, d):
        return "%.*f [%.*f--%.*f]" % (d, v["p50_ms_median"], d, v["p50_ms_range"][0], d, v["p50_ms_range"][1]), \
               "%.*f [%.*f--%.*f]" % (d, v["p99_ms_median"], d, v["p99_ms_range"][0], d, v["p99_ms_range"][1])
    for key, label, d in (("full_admissibility_c4_below_threshold", "for full admissibility below the approval threshold", 3),
                          ("full_admissibility_c4_token_verified", "with an approval token verified", 3),
                          ("composition_closure_isolated", "for composition closure alone", 4),
                          ("envelope_narrowing", "per hop for envelope narrowing, meet and re-sign", 3)):
        a, b = rng(lat[key], d)
        claim("latency: %s" % key, "%s\\,ms %s (p99 %s)" % (a, label, b))
    claim("abstract: decision cost", "A decision takes %.2f\\,ms"
          % lat["full_admissibility_c4_below_threshold"]["p50_ms_median"])
    claim("conclusion: decision cost", "a decision takes %.2f\\,ms in process"
          % lat["full_admissibility_c4_below_threshold"]["p50_ms_median"])
    fa, tv = lat["full_admissibility_c4_below_threshold"], lat["full_admissibility_c4_token_verified"]
    claim("implementation validation: admissibility", "full six-condition admissibility %.3f\\,ms p50, %.3f\\,ms p99, "
          "highest observed p99 across repetitions %.3f\\,ms"
          % (fa["p50_ms_median"], fa["p99_ms_median"], max(r["p99_ms"] for r in fa["repetitions"])))
    claim("token verification cost", "which adds roughly %.2f\\,ms at the median"
          % (tv["p50_ms_median"] - fa["p50_ms_median"]))
    meta = load(EVALS / "latency" / "results" / "latency_revision_linux.json")["metadata"]
    ghz = float(re.search(r"@ ([\d.]+)GHz", meta["host"]["cpu"]).group(1))
    check("latency host is an Intel Xeon under Linux", "Xeon" in meta["host"]["cpu"] and meta["host"]["platform"].startswith("Linux"))
    claim("latency host", "On a %d-vCPU Intel Xeon (%.1f\\,GHz) Linux host with CPython~%s"
          % (meta["host"]["cpu_count"], ghz, ".".join(meta["python"]["version"].split(".")[:2])))
    claim("latency host (appendix)", "%d-vCPU Intel Xeon (%.1f\\,GHz) Linux host, CPython %s"
          % (meta["host"]["cpu_count"], ghz, meta["python"]["version"]))
    words5 = {5: "five"}
    claim("latency method", "over %s iterations following %d warmup iterations"
          % ("{,}".join(thousands(meta["iterations_per_repetition"]).split(",")), meta["warmup_iterations"]))
    claim("latency repetitions", "We report the median across %s independent repetitions"
          % words5.get(meta["repetitions"], meta["repetitions"]))
    lat_files = sorted((EVALS / "latency" / "results").glob("latency_*.json"))
    reruns = [load(f_) for f_ in lat_files if "rerun" in f_.name]
    check("loaded-host reruns ran on the preprint's host",
          all("i5-1245U" in r_["metadata"]["host"]["cpu"] and "Windows 11" in r_["metadata"]["host"]["os"] for r_ in reruns))
    rfa = [r_["results"]["full_admissibility_c4_below_threshold"] for r_ in reruns]
    claim("loaded-host reruns", "%s further executions of the same protocol" % {2: "two"}.get(len(reruns), len(reruns)))
    claim("loaded-host rerun figures", "produced %.3f--%.3f\\,ms p50 and %.3f--%.3f\\,ms p99 for full admissibility, "
          "with individual repetitions reaching %.2f\\,ms p99"
          % (min(v["p50_ms_median"] for v in rfa), max(v["p50_ms_median"] for v in rfa),
             min(v["p99_ms_median"] for v in rfa), max(v["p99_ms_median"] for v in rfa),
             max(r["p99_ms"] for v in rfa for r in v["repetitions"])))
    claim("latency executions committed", "All %s executions are committed" % {4: "four"}.get(len(lat_files), len(lat_files)))
    sub = [load(f_) for f_ in lat_files if f_.name == "latency_appendix_d.json"][0]
    check("fourth execution ran on the preprint's host", "i5-1245U" in sub["metadata"]["host"]["cpu"])
    sfa = sub["results"]["full_admissibility_c4_below_threshold"]
    claim("fourth latency execution", "the fourth being the preprint's in-protocol run on that host "
          "(%.3f\\,ms p50, %.3f\\,ms p99)" % (sfa["p50_ms_median"], sfa["p99_ms_median"]))
    sc = load(EVALS / "scalability" / "results" / "scalability.json")

    def span(rows):
        v = [r["p50_ms"] for r in rows]
        return "between %.3f and %.3f\\,ms" % (min(v), max(v))
    claim("history flat", span(sc["history"]) + " from %d to %s acts"
          % (sc["history"][0]["history"], thousands(sc["history"][-1]["history"])))
    claim("pairs flat", span(sc["pairs"]) + " from %d to %s prohibited pairs"
          % (sc["pairs"][0]["pairs"], thousands(sc["pairs"][-1]["pairs"])))
    hv = [r["p50_ms"] for r in sc["history"]]
    claim("appendix: history lengths agree", "measurements at session lengths from %d to %s acts agree to within %.3f\\,ms at the median"
          % (sc["history"][0]["history"], thousands(sc["history"][-1]["history"]),
             math.ceil(round((max(hv) - min(hv)) * 1000, 6)) / 1000))
    claim("depth flat", span(sc["depth"]) + " from depth~%d to depth~%d" % (sc["depth"][0]["depth"], sc["depth"][-1]["depth"]))
    claim("ordered restrictions linear", "from %.3f\\,ms with one to %.2f\\,ms with %d"
          % (sc["ktuples"][0]["p50_ms"], sc["ktuples"][-1]["p50_ms"], sc["ktuples"][-1]["ktuples"]))
    ks = [r["k"] for r in sc["k"]]
    claim("length range", "not with their length (%d to %d steps;" % (min(ks), max(ks)))
    kout = max(sc["k"], key=lambda r: r["p50_ms"])
    krest = {"%.3f" % r["p50_ms"] for r in sc["k"] if r is not kout}
    check("length sweep: every point but the outlier rounds to one value", len(krest) == 1, str(krest))
    claim("length outlier", "one outlier, %.3f\\,ms at %d steps" % (kout["p50_ms"], kout["k"]))
    th = {r["workers"]: r["decisions_per_s"] for r in sc["sessions"]}
    claim("throughput", "one process decided %s actions per second, four processes %s"
          % (thousands(int(round(th[1], -2))), thousands(int(round(th[4], -2)))))
    pe = {r["pairs"]: r["p50_ms"] for r in sc["pairs_env"]}
    claim("pairs in the envelope", "%.2f\\,ms at 1,000 pairs and %.1f\\,ms at 10,000" % (pe[1000], pe[10000]))
    p99s = [r["p99_ms"] for k in ("history", "pairs", "ktuples", "k", "depth") for r in sc[k]]
    claim("tail range", "between %.2f and %.1f\\,ms across the sweeps with the pairs held by the checker"
          % (min(p99s), max(p99s)))
    pe99 = {r["pairs"]: r["p99_ms"] for r in sc["pairs_env"]}
    claim("tail with pairs in the envelope", "(%.2f and %.1f\\,ms with 1,000 and 10,000 pairs carried in the envelope)"
          % (pe99[1000], pe99[10000]))
    for key, xk in (("history", "history"), ("pairs", "pairs"), ("ktuples", "ktuples")):
        coords = " ".join("(%d,%.4f)" % (r[xk], r["p50_ms"]) for r in sc[key])
        claim("figure coordinates: %s" % key, coords)
    claim("figure coordinates: sessions",
          " ".join("(%d,%.3f)" % (r["workers"], r["decisions_per_s"] / 1000) for r in sc["sessions"]))

    # -- Impact calibration and attenuation (read from the evaluation code) ----
    section("Calibration (Appendix: calibration, blast-radius calibration; configuration example)")
    wre = re.compile(r"ImpactWeights\((?:alpha=)?([\d.]+),\s*(?:beta=)?([\d.]+),\s*(?:gamma=)?([\d.]+)\)")
    tre = re.compile(r"approval_threshold=([\d.]+)")

    def calib(rel):
        src = (ROOT / rel).read_text(encoding="utf-8")
        return wre.search(src).groups(), tre.search(src).group(1)
    ad_w, ad_t = calib("evals/agentdojo/apc_defense/session_state.py")
    cs_w, cs_t = calib("evals/langgraph_mcp/gateway.py")
    dl_w, dl_t = calib("evals/delegation/run_delegation.py")
    lt_w, lt_t = calib("scripts/benchmark_latency.py")
    check("calibration: AgentDojo, case study and delegation share weights and threshold",
          ad_w == cs_w == dl_w and ad_t == cs_t == dl_t, str((ad_w, ad_t, cs_w, cs_t, dl_w, dl_t)))
    claim("calibration values", "AgentDojo, the case study and the delegation scenarios use $(%s)$ and $\\theta=%s$, "
          "and the latency fixture $(%s)$ with $\\theta=%s$" % (",".join(ad_w), ad_t, ",".join(lt_w), lt_t))
    claim("configuration example: approval", "approval: {threshold: %s, weights: [%s]," % (cs_t, ", ".join(cs_w)))
    att = re.search(r"attenuation=([\d.]+)", (ROOT / "evals/langgraph_mcp/gateway.py").read_text(encoding="utf-8")).group(1)
    claim("case-study attenuation (discussion)", "the per-hop factor $\\lambda=%s$ of the case study" % att)
    claim("case-study attenuation (appendix)", "in the case study $\\beta_{\\max}(p_i) = %s \\cdot \\beta_{\\max}(p_{i-1})$" % att)
    claim("configuration example: attenuation", "attenuation: %s}" % att)

    # -- Pinned versions of the evaluation dependencies ------------------------
    section("Evaluation dependency versions (Sections 6.4, Appendix: artifacts)")

    def pin(rel, name):
        return re.search(r"^%s==([\d.]+)" % name, (ROOT / rel).read_text(encoding="utf-8"), re.M).group(1)
    lg, mc = pin("evals/langgraph_mcp/requirements.txt", "langgraph"), pin("evals/langgraph_mcp/requirements.txt", "mcp")
    adv = pin("evals/requirements-evals.txt", "agentdojo")
    claim("case-study versions", "LangGraph~%s with an MCP server (MCP Python SDK~%s)"
          % (".".join(lg.split(".")[:2]), ".".join(mc.split(".")[:2])))
    claim("reproduction versions", "the AgentDojo replays (%s, suites v1.2.2, no model) and the case study (LangGraph~%s, MCP~%s)"
          % (adv, lg, mc))

    # -- Implementation size and test count ---------------------------------
    section("Implementation size (Appendix: implementation)")

    def loc(folder):
        return sum(1 for p in (ROOT / folder).rglob("*.py") if "__pycache__" not in p.parts
                   for line in p.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
    claim("source lines", "%s non-blank lines of source" % thousands(loc("apc")))
    claim("test lines", "%s of tests)" % thousands(loc("tests")))
    py = ROOT / ".venv" / "bin" / "python"
    proc = subprocess.run([str(py if py.exists() else sys.executable), "-m", "pytest", "--collect-only", "-q",
                           str(ROOT / "tests")], capture_output=True, text=True, cwd=str(ROOT))
    m = re.search(r"(\d+) tests? collected", proc.stdout)
    if m:
        claim("test count", "runs the %s tests" % m.group(1))
    else:
        check("test count", False, "pytest --collect-only failed")

    print()
    print("=" * 82)
    unused = set(REFERENCE) - SEEN - skipped
    check("all applicable reference entries checked", not unused, ", ".join(sorted(unused)))
    if FAILS:
        print("FAILED: %d" % len(FAILS))
        for f in FAILS:
            print("   -", f)
    else:
        print("ALL APPLICABLE REPORTED VALUES AGREE WITH THE COMMITTED ARTIFACTS")
    print("=" * 82)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
