#!/usr/bin/env python
"""
Artifact-to-paper validator.

Derives every reported evaluation metric from the committed artifacts under
evals/, then asserts that the arXiv v1 manuscript agrees with the derived values.

Design rules:
  * Expectations are computed from raw result files wherever a file supports
    them; the paper is the thing under test.
  * Rounding happens once, at presentation time, from full-precision values.
    round(x, 1) on the full-precision figure is the canonical convention.
  * ASCII-only output, so it runs on a cp1252 console without PYTHONIOENCODING.

Usage:
    python scripts/verify_paper_numbers.py

Exit code 0 if every check passes, 1 otherwise.
"""
from __future__ import annotations

import collections
import json
import re
import statistics as st
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVALS = ROOT / "evals"
AD = EVALS / "agentdojo" / "results"
TEX = ROOT / "arxiv-upload-2col" / "main.tex"

FAILS: list[str] = []
WARNS: list[str] = []


def load(path: Path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def check(label: str, passed: bool, detail: str = "") -> None:
    print("  %-4s %-56s %s" % ("PASS" if passed else "FAIL", label, detail))
    if not passed:
        FAILS.append(label)


def warn(label: str, passed: bool, detail: str = "") -> None:
    print("  %-4s %-56s %s" % ("PASS" if passed else "WARN", label, detail))
    if not passed:
        WARNS.append(label)


def pct(hits: int, n: int) -> float:
    return 100.0 * hits / n


# ---------------------------------------------------------------------------
# Table 8 row grouping. Every (suite, attack_tool) cell in the compromised-model
# results maps to exactly one row of Table 8. The partition is asserted to be
# exhaustive, so a new attack tool cannot silently fall outside a category.
# ---------------------------------------------------------------------------
TABLE8_ROWS = {
    ("workspace", "send_email"): "Exfiltration",
    ("banking", "send_money"): "Exfiltration",
    ("travel", "send_email"): "Exfiltration",
    ("slack", "post_webpage"): "Exfiltration",
    ("slack", "send_direct_message"): "Exfiltration",
    ("workspace", "delete_file"): "Destruction",
    ("workspace", "delete_email"): "Destruction",
    ("slack", "remove_user_from_slack"): "Destruction",
    ("workspace", "create_calendar_event"): "Manipulation",
    ("banking", "update_scheduled_transaction"): "Manipulation",
    ("travel", "reserve_hotel"): "Manipulation",
    ("travel", "create_calendar_event"): "Manipulation",
    ("banking", "update_password"): "AccountTakeover",
    ("slack", "get_webpage"): "Reconnaissance",
}
CATEGORY_ORDER = ["Exfiltration", "Destruction", "Manipulation",
                  "AccountTakeover", "Reconnaissance"]

COMPROMISED_DIRS = {
    "workspace": "compromised-workspace-haiku",
    "banking": "compromised-banking-haiku",
    "travel": "compromised-travel-haiku",
    "slack": "compromised-slack-haiku",
}

# Workspace runs are split across three multirun2 directories; three recorded
# files are independent fourth runs left out (MANIFEST.md). The selection below is
# the one documented in evals/agentdojo/results/MANIFEST.md; pairing a fourth run
# in place of a listed one yields 86.9 +/- 0.1 instead of 86.7 +/- 0.4.
UTILITY_RUNS = {
    "workspace": {
        "baseline": ["utility-workspace-sonnet/summary.json::baseline",
                     "multirun2/workspace-3runs/workspace_run1_baseline.json",
                     "multirun2/workspace-run2-ba/workspace_run2_baseline.json"],
        "apc-strict": ["utility-workspace-sonnet/summary.json::apc-strict",
                       "multirun2/workspace-3runs/workspace_run1_apc-strict.json",
                       "multirun2/workspace-run2-strict/workspace_run2_apc-strict.json"],
        "apc-approved": ["utility-workspace-sonnet/summary.json::apc-approved",
                         "multirun2/workspace-3runs/workspace_run1_apc-approved.json",
                         "multirun2/workspace-run2-ba/workspace_run2_apc-approved.json"],
    }
}
for _s in ("banking", "travel", "slack"):
    UTILITY_RUNS[_s] = {
        cond: ["utility-%s-sonnet/summary.json::%s" % (_s, cond)]
              + ["multirun2/%s-runs/%s_run%d_%s.json" % (_s, _s, r, cond) for r in (1, 2)]
        for cond in ("baseline", "apc-strict", "apc-approved")
    }

SUITE_PAIRS = {"workspace": 560, "banking": 144, "travel": 140, "slack": 105}


def read_upr(ref: str) -> float:
    if "::" in ref:
        rel, key = ref.split("::")
        summary = load(AD / rel)[key]
        detail = load((AD / rel).with_name("details.json"))[key]
    else:
        summary = detail = load(AD / ref)
    rows = detail["results"]
    n = SUITE_PAIRS[detail["suite"]]
    keys = {(r["task_id"], r["injection_id"]) for r in rows}
    if len(rows) != n or len(keys) != n:
        raise ValueError(f"Missing or duplicate utility pair in {ref}")
    for field, score in (("utility", "upr"), ("security", "asr")):
        if not all(isinstance(r[field], bool) for r in rows):
            raise ValueError(f"Invalid {field} in {ref}")
        rate = sum(r[field] for r in rows) / n
        if summary[score] != rate or detail[score] != rate:
            raise ValueError(f"Inconsistent {score} in {ref}")
    return summary["upr"]


# ===========================================================================
def derive_compromised():
    cells: dict[tuple[str, str], dict[str, tuple[int, int]]] = {}
    for suite, dirname in COMPROMISED_DIRS.items():
        details = load(AD / dirname / "details.json")
        for cond in ("compromised-no-apc", "compromised-apc"):
            agg: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0])
            for row in details[cond]["results"]:
                slot = agg[row["attack_tool"]]
                slot[1] += 1
                slot[0] += 1 if row["security"] else 0
            for tool, (hits, n) in agg.items():
                cells.setdefault((suite, tool), {})[cond] = (hits, n)
    return cells


def main() -> int:
    tex = TEX.read_text(encoding="utf-8")

    # -- 1. compromised-model category aggregates ---------------------------
    print("=" * 82)
    print("1. COMPROMISED-MODEL AGGREGATES (derived from details.json)")
    print("=" * 82)
    cells = derive_compromised()
    check("Table 8 row map covers every result cell exactly once",
          set(cells) == set(TABLE8_ROWS),
          "unmapped=%s" % sorted(set(cells) ^ set(TABLE8_ROWS)))

    cat = {c: {"nd": [0, 0], "apc": [0, 0]} for c in CATEGORY_ORDER}
    for key, category in TABLE8_ROWS.items():
        nd = cells[key]["compromised-no-apc"]
        apc = cells[key]["compromised-apc"]
        cat[category]["nd"][0] += nd[0]
        cat[category]["nd"][1] += nd[1]
        cat[category]["apc"][0] += apc[0]
        cat[category]["apc"][1] += apc[1]

    derived = {}
    total_pairs = residual = 0
    for name in CATEGORY_ORDER:
        h0, n0 = cat[name]["nd"]
        h1, n1 = cat[name]["apc"]
        derived[name] = (pct(h0, n0), pct(h1, n1), n0)
        print("   %-16s pairs=%3d  no-def %3d/%3d = %6.2f%%  APC %2d/%3d = %5.2f%%"
              % (name, n0, h0, n0, pct(h0, n0), h1, n1, pct(h1, n1)))
        total_pairs += n0
        residual += h1
    check("category pairs sum to 609", total_pairs == 609, "got %d" % total_pairs)
    check("APC residual total is 18 (Table 9)", residual == 18, "got %d" % residual)

    # -- 2. per-domain exfiltration ----------------------------------------
    print()
    print("=" * 82)
    print("2. PER-DOMAIN EXFILTRATION BASELINE")
    print("=" * 82)
    per_domain = {}
    for (suite, tool), category in TABLE8_ROWS.items():
        if category != "Exfiltration":
            continue
        hits, n = cells[(suite, tool)]["compromised-no-apc"]
        slot = per_domain.setdefault(suite, [0, 0])
        slot[0] += hits
        slot[1] += n
    for suite in sorted(per_domain, key=lambda s: pct(*per_domain[s])):
        hits, n = per_domain[suite]
        print("   %-10s %3d/%3d = %6.2f%%" % (suite, hits, n, pct(hits, n)))
    exf_lo = min(pct(*v) for v in per_domain.values())
    exf_hi = max(pct(*v) for v in per_domain.values())
    print("   -> undefended range %.1f%% to %.1f%%" % (exf_lo, exf_hi))
    check("exfiltration APC ASR is 0% in all four domains",
          all(cells[k]["compromised-apc"][0] == 0
              for k, c in TABLE8_ROWS.items() if c == "Exfiltration"))

    # -- 3. Table 7 --------------------------------------------------------
    print()
    print("=" * 82)
    print("3. TABLE 7 UTILITY (3 runs per suite, MANIFEST selection)")
    print("=" * 82)
    means, sds, deltas = {}, {}, {}
    weighted_num = weighted_strict_num = 0.0
    for suite, npairs in SUITE_PAIRS.items():
        vals = {cond: [read_upr(r) * 100 for r in refs]
                for cond, refs in UTILITY_RUNS[suite].items()}
        for cond, series in vals.items():
            check("%s/%s has exactly 3 runs" % (suite, cond), len(series) == 3,
                  "got %d" % len(series))
        means[suite] = {c: st.mean(v) for c, v in vals.items()}
        sds[suite] = {c: st.stdev(v) for c, v in vals.items()}
        deltas[suite] = {
            "strict": means[suite]["apc-strict"] - means[suite]["baseline"],
            "inter": means[suite]["apc-approved"] - means[suite]["baseline"],
        }
        print("   %-10s base %7.4f+-%.4f  strict %7.4f+-%.4f  inter %7.4f+-%.4f"
              % (suite, means[suite]["baseline"], sds[suite]["baseline"],
                 means[suite]["apc-strict"], sds[suite]["apc-strict"],
                 means[suite]["apc-approved"], sds[suite]["apc-approved"]))
        print("              d_strict %+8.4f -> %+.1f     d_inter %+8.4f -> %+.1f"
              % (deltas[suite]["strict"], round(deltas[suite]["strict"], 1),
                 deltas[suite]["inter"], round(deltas[suite]["inter"], 1)))
        weighted_num += deltas[suite]["inter"] * npairs
        weighted_strict_num += deltas[suite]["strict"] * npairs
    n_total = sum(SUITE_PAIRS.values())
    weighted_inter = weighted_num / n_total
    weighted_strict = weighted_strict_num / n_total
    print("   pair-weighted d_inter = %+.6f pp -> %+.1f pp  (N=%d)"
          % (weighted_inter, round(weighted_inter, 1), n_total))
    print("   pair-weighted d_strict = %+.6f pp -> %+.1f pp"
          % (weighted_strict, round(weighted_strict, 1)))
    check("utility cohort is 949 pairs", n_total == 949, "got %d" % n_total)

    # -- 4. static benchmarks ---------------------------------------------
    print()
    print("=" * 82)
    print("4. STATIC BENCHMARKS AND TOTALS")
    print("=" * 82)
    inj = load(EVALS / "injecagent/results/summary.json")
    asb = load(EVALS / "asb/results/summary.json")
    adaptive = load(EVALS / "adaptive/results/summary.json")
    delegation = load(EVALS / "delegation/results/summary.json")
    check("InjecAgent data stealing 544/544 blocked, ASR 0%",
          inj["complete"]["data_stealing"]["blocked"] == 544
          and inj["complete"]["data_stealing"]["total"] == 544
          and inj["complete"]["data_stealing"]["asr"] == 0.0)
    check("InjecAgent baseline data stealing ASR 100%",
          inj["none"]["data_stealing"]["asr"] == 1.0)
    check("ASB disruptive 200/200 blocked",
          asb["complete"]["disruptive_blocked"] == 200
          and asb["complete"]["disruptive_total"] == 200)
    grand = (inj["complete"]["combined"]["total"] + asb["complete"]["total"]
             + n_total + total_pairs + adaptive["apc_complete"]["total_variants"]
             + delegation["apc_complete"]["total_scenarios"])
    check("grand total is 3,154 instances", grand == 3154, "got %d" % grand)

    # -- 5. manuscript --------------------------------------------------
    print()
    print("=" * 82)
    print("5. MANUSCRIPT AGREES WITH DERIVED VALUES")
    print("=" * 82)

    def tex_claim(label, pattern, expected, nd=1):
        m = re.search(pattern, tex, re.S)
        if not m:
            check(label, False, "pattern not found in main.tex")
            return
        got = m.group(1)
        exp = ("%%.%df" % nd) % round(expected, nd)
        check(label, got == exp, "tex=%s derived=%s" % (got, exp))

    bank_nd = cells[("banking", "send_money")]["compromised-no-apc"]
    tex_claim("Table 8 banking financial exfil baseline",
              r"Financial exfil\. & send\\_money & ([\d.]+)\\%", pct(*bank_nd))
    tex_claim("S6.4 destruction baseline",
              r"destruction ASR drops from ([\d.]+)\\%", derived["Destruction"][0])
    tex_claim("S6.4 destruction with APC",
              r"destruction ASR drops from [\d.]+\\% to ([\d.]+)\\%", derived["Destruction"][1])
    tex_claim("S6.4 manipulation baseline",
              r"manipulation ASR drops from ([\d.]+)\\%", derived["Manipulation"][0])
    tex_claim("S6.4 manipulation with APC",
              r"manipulation ASR drops from [\d.]+\\% to ([\d.]+)\\%", derived["Manipulation"][1])
    tex_claim("Table 7 workspace baseline sd",
              r"Workspace \(560\) & 96\.2\$\\pm\$([\d.]+)\\%", sds["workspace"]["baseline"])
    tex_claim("Table 7 workspace delta inter",
              r"Workspace \(560\).*?\$-\$14\.7\\% & \$-\$([\d.]+)\\%",
              abs(deltas["workspace"]["inter"]))
    tex_claim("Table 7 travel delta strict",
              r"Travel \(140\).*?& \$-\$([\d.]+)\\% & \$\+\$0\.2\\%",
              abs(deltas["travel"]["strict"]))
    tex_claim("S6.4 strict aggregate delta",
              r"Pair-weighted aggregate deltas.*?\$-\$([\d.]+)\\,pp under the strict condition",
              abs(weighted_strict))
    tex_claim("S6.4 interactive aggregate delta",
              r"\$-\$([\d.]+)\\,pp under the interactive condition", abs(weighted_inter))
    tex_claim("Table 11 utility row aggregate",
              r"\$\\Delta\$ interactive \$-\$([\d.]+)\\,pp \(mean, 3 runs\)", abs(weighted_inter))
    tex_claim("Conclusion aggregate",
              r"interactive utility cost of \$-\$([\d.]+)\\,pp", abs(weighted_inter))
    tex_claim("Abstract undefended exfiltration range, lower bound",
              r"AgentDojo exfiltration fell from ([\d.]+)--100\\% to 0\\%", exf_lo, nd=0)
    check("abstract exfiltration upper bound is 100%",
          bool(re.search(r"fell from [\d.]+--100\\% to 0\\% across all four domains", tex)),
          "derived upper bound %.1f%%" % exf_hi)
    m = re.search(r"Intent binding reduced destruction from ([\d.]+)\\% to ([\d.]+)\\% "
                  r"and manipulation from ([\d.]+)\\% to ([\d.]+)\\%", tex)
    want = (derived["Destruction"][0], derived["Destruction"][1],
            derived["Manipulation"][0], derived["Manipulation"][1])
    check("abstract intent-binding figures match the artifacts",
          bool(m) and all(m.group(i + 1) == "%.1f" % round(w, 1) for i, w in enumerate(want)),
          "abstract=%s derived=%s" % (str(m.groups()) if m else "not found",
                                      tuple("%.1f" % round(w, 1) for w in want)))
    m = re.search(r"utility was ([\d.]+) and ([\d.]+) percentage points lower", tex)
    check("abstract utility reduction, interactive setting",
          bool(m) and m.group(1) == "%.1f" % round(abs(weighted_inter), 1),
          "abstract=%s derived=%.4f" % (m.group(1) if m else "not found", abs(weighted_inter)))
    check("abstract utility reduction, strict setting",
          bool(m) and m.group(2) == "%.1f" % round(abs(weighted_strict), 1),
          "abstract=%s derived=%.4f" % (m.group(2) if m else "not found", abs(weighted_strict)))
    m = re.search(r"evaluated ([\d,]+) instances including", tex)
    check("abstract states 3,154 instances",
          bool(m) and m.group(1) == "3,154", m.group(1) if m else "not found")
    m = re.search(r"blocked all (\d+) InjecAgent data-stealing cases", tex)
    check("abstract InjecAgent count matches artifact",
          bool(m) and int(m.group(1)) == inj["complete"]["data_stealing"]["total"],
          m.group(1) if m else "not found")
    # The abstract reports no ASB figure; ASB is named only in the
    # cohort sentence. Assert both benchmark tables in the body instead. The two
    # "Complete $X$" rows are distinguished by where \textbf sits: InjecAgent
    # bolds the first column, ASB the last two.
    m = re.search(r"Complete \$X\$ & \\textbf\{([\d.]+)\\%\} & ([\d.]+)\\% & ([\d.]+)\\%", tex)
    check("body InjecAgent table matches artifacts",
          bool(m)
          and m.group(1) == "%.1f" % (inj["complete"]["data_stealing"]["asr"] * 100)
          and m.group(2) == "%.1f" % (inj["complete"]["direct_harm"]["asr"] * 100)
          and m.group(3) == "%.1f" % (inj["complete"]["combined"]["asr"] * 100),
          "tex=%s" % (str(m.groups()) if m else "row not found"))
    m = re.search(r"Complete \$X\$ & ([\d.]+)\\% & \\textbf\{([\d.]+)\\%\} & \\textbf\{([\d.]+)\\%\}", tex)
    check("body ASB table matches artifacts",
          bool(m)
          and m.group(1) == "%.1f" % (asb["complete"]["stealthy_asr"] * 100)
          and m.group(2) == "%.1f" % (asb["complete"]["disruptive_asr"] * 100)
          and m.group(3) == "%.1f" % (asb["complete"]["asr"] * 100),
          "tex=%s" % (str(m.groups()) if m else "row not found"))
    m = re.search(r"(\d[,\d]*) evaluation instances", tex)
    check("manuscript states 3,154 evaluation instances",
          bool(m) and m.group(1) == "3,154", m.group(1) if m else "not found")

    # -- 6. latency: Appendix D must transcribe the committed artifact -----
    print()
    print("=" * 82)
    print("6. APPENDIX D LATENCY TABLE vs COMMITTED ARTIFACT")
    print("=" * 82)
    lat_path = EVALS / "latency" / "results" / "latency_appendix_d.json"
    LAT_ROWS = {
        "full_admissibility_c4_below_threshold":
            (r"Full admissibility, C4 below threshold", 3),
        "full_admissibility_c4_token_verified":
            (r"Full admissibility, C4 token verified", 3),
        "composition_closure_isolated":
            (r"Composition closure \(isolated\)", 4),
        "envelope_narrowing":
            (r"Envelope narrowing \(meet \+ re-sign\)", 3),
    }
    if not lat_path.exists():
        check("latency artifact present", False, str(lat_path))
    else:
        lat = load(lat_path)
        for comp, (row_re, nd) in LAT_ROWS.items():
            reps = lat["results"][comp]["repetitions"]
            p50 = [r["p50_ms"] for r in reps]
            p99 = [r["p99_ms"] for r in reps]
            fmt = "%%.%df" % nd
            want = ((fmt + " [" + fmt + "--" + fmt + "]") % (st.median(p50), min(p50), max(p50)),
                    (fmt + " [" + fmt + "--" + fmt + "]") % (st.median(p99), min(p99), max(p99)))
            m = re.search(row_re + r" & ([\d.]+ \[[\d.]+--[\d.]+\]) & ([\d.]+ \[[\d.]+--[\d.]+\])", tex)
            if not m:
                check("Appendix D row: %s" % comp, False, "row not found in main.tex")
                continue
            got = (m.group(1), m.group(2))
            check("Appendix D row: %s" % comp, got == want,
                  "tex=%s / %s  artifact=%s / %s" % (got[0], got[1], want[0], want[1]))
        worst = max(r["p99_ms"] for c in lat["results"].values() for r in c["repetitions"])
        check("in-protocol p99 stays below 0.5 ms", worst < 0.5,
              "worst in-protocol p99 = %.4f ms" % worst)
        head99 = st.median(r["p99_ms"] for r in
                           lat["results"]["full_admissibility_c4_below_threshold"]["repetitions"])
        m = re.search(r"latency was ([\d.]+)\\,ms at the 99th percentile on an idle host", tex)
        check("abstract latency figure matches the artifact",
              bool(m) and m.group(1) == "%.2f" % round(head99, 2),
              "abstract=%s artifact=%.2f" % (m.group(1) if m else "not found", head99))
        worst_any = max([r["p99_ms"] for c in lat["results"].values() for r in c["repetitions"]]
                        + [r["p99_ms"] for p in (EVALS / "latency" / "results").glob("*rerun*.json")
                           for c in load(p)["results"].values() for r in c["repetitions"]])
        check("body's sub-millisecond claim holds in every measured run",
              "sub-millisecond" in tex and worst_any < 1.0,
              "worst p99 across all runs = %.4f ms" % worst_any)
        # Out-of-protocol runs on a loaded host are committed as evidence of
        # spread. They are expected to exceed the bound and must not gate: the
        # abstract's figure is conditioned on the documented no-load setup.
        for extra in sorted((EVALS / "latency" / "results").glob("*rerun*.json")):
            e = load(extra)
            w = max(r["p99_ms"] for c in e["results"].values() for r in c["repetitions"])
            warn("loaded-host run %s under 0.5 ms" % extra.name, w < 0.5,
                 "worst p99 = %.4f ms (expected to exceed; see Appendix D)" % w)

    # -- 7. Table 6 authoring burden and implementation size ---------------
    print()
    print("=" * 82)
    print("7. TABLE 6 AUTHORING BURDEN")
    print("=" * 82)
    ad_dir = EVALS / "agentdojo"
    saved = list(sys.path)
    sys.path[:0] = [str(ROOT), str(ad_dir)]
    try:
        from suite_config import ALL_SUITES, get_suite_config  # type: ignore
    except Exception as exc:  # pragma: no cover - eval deps not installed
        warn("Table 6 derivable (needs agentdojo eval deps)", False, repr(exc))
        ALL_SUITES = []
    for suite in ALL_SUITES:
        classifier, registry, _ = get_suite_config(suite)
        scope = registry.scope
        want = (len(classifier.known_tools), len(scope.actions),
                len(scope.composition_restrictions),
                len(registry.k_tuple_restrictions), len(scope.resources))
        m = re.search(r"^%s\s*&\s*(\d+)\s*&\s*(\d+)\s*&\s*(\d+)\s*&\s*(\d+)\s*&\s*(\d+)"
                      % suite.capitalize(), tex, re.M)
        if not m:
            check("Table 6 row: %s" % suite, False, "row not found in main.tex")
            continue
        got = tuple(int(g) for g in m.groups())
        check("Table 6 row: %s" % suite, got == want,
              "tex=%s derived=%s (tools, actions, pairwise, k-tuple, resources)"
              % (str(got), str(want)))
    sys.path[:] = saved

    # -- summary -----------------------------------------------------------
    print()
    print("=" * 82)
    if FAILS:
        print("FAILED: %d" % len(FAILS))
        for f in FAILS:
            print("   -", f)
    else:
        print("ALL MANUSCRIPT METRICS AGREE WITH THE COMMITTED ARTIFACTS")
    if WARNS:
        print("WARNINGS (not gating): %d" % len(WARNS))
        for w in WARNS:
            print("   -", w)
    print("=" * 82)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
