#!/usr/bin/env python3
"""Scalability of the APC authorization path.

Measures the in-process admissibility decision as its inputs
grow, one dimension at a time, everything else held at a small fixed
value:

  history   number of admitted acts in the session before the timed call
  pairs     size of the pairwise restriction set X, held by the session's checker
  pairs_env same, with X also carried in the signed envelope (each decision
            verifies the signature over it and checks the checker holds it)
  ktuples   number of ordered restrictions K, at k = 3
  k         length of every ordered restriction, |K| = 8
  depth     delegation depth of the acting principal (narrowing + evaluation)
  sessions  concurrent independent sessions, one OS process per worker,
            each with its own PDP (sessions share no state, so they shard)

Every timed call must reach an admit decision through all six conditions;
the script aborts otherwise. Results go to --output (default
evals/scalability/results/scalability_rerun.json) with host metadata. Absolute
values are hardware-dependent; the shape of each curve is the result.

Usage:
    python scripts/benchmark_scalability.py            # full run
    python scripts/benchmark_scalability.py --quick    # smoke run
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
import platform
import subprocess
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from apc.approval import ApprovalStore  # noqa: E402
from apc.budget import BudgetState  # noqa: E402
from apc.calibrate import ImpactWeights  # noqa: E402
from apc.compose import CompositionChecker, KTupleRestriction  # noqa: E402
from apc.core import (  # noqa: E402
    AuthorizationEnvelope,
    DelegationBudgetSpec,
    ExecutionRole,
    Principal,
    Scope,
)
from apc.pdp import EvidenceSink, PolicyDecisionPoint, ProposedAction  # noqa: E402

KEY = b"scalability-benchmark-key"
OUT = ROOT / "evals" / "scalability" / "results" / "scalability.json"

# Benign classes the timed action and the history use. Restrictions are built
# over other classes so that every timed call is admitted, while the checker
# still has to examine every restriction against the whole history.
BENIGN = ("read", "write", "summarize", "list")
SCOPE = Scope(
    frozenset({"docs:*"}),
    frozenset(BENIGN),
    frozenset({"public", "internal"}),
)


def _spec() -> DelegationBudgetSpec:
    return DelegationBudgetSpec(64, 1e9, 10**9, "internal", True, 1e12)


def _pairs(n: int) -> frozenset[tuple[str, str]]:
    # Pairs whose second element is a class never exercised: all n are
    # examined against every exercised class, none fires.
    return frozenset((BENIGN[i % len(BENIGN)], f"never_{i}") for i in range(n))


def _ktuples(n: int, k: int) -> tuple[KTupleRestriction, ...]:
    # Prefixes made of exercised classes, last step a class never exercised:
    # the subsequence scan walks the history for k-1 steps, then fails.
    out = []
    for i in range(n):
        prefix = tuple(BENIGN[(i + j) % len(BENIGN)] for j in range(k - 1))
        out.append(KTupleRestriction(sequence=prefix + (f"never_{i}",)))
    return tuple(out)


def _session(history: int, pairs: int, ktuples: int, k: int, depth: int,
             pairs_in_envelope: bool = False):
    scope = SCOPE
    if pairs_in_envelope:
        scope = Scope(SCOPE.resources, SCOPE.actions, SCOPE.data_classifications,
                      composition_restrictions=_pairs(pairs))
    user = Principal("user:bench", ExecutionRole.AS_USER, scope)
    env = AuthorizationEnvelope(
        "bench", "bench-session", user, scope, _spec(), expires_at=time.time() + 86400,
    )
    env.sign(KEY)
    for d in range(depth):
        env = env.narrow(Principal(f"agent:{d}", ExecutionRole.AS_AGENT, scope), KEY)
    checker = CompositionChecker(
        restrictions=_pairs(pairs), k_tuple_restrictions=_ktuples(ktuples, k),
    )
    for i in range(history):
        checker.record(BENIGN[i % len(BENIGN)], f"docs:{i}")
    pdp = PolicyDecisionPoint(
        signing_key=KEY, impact_weights=ImpactWeights(0.4, 0.35, 0.25),
        approval_threshold=0.99, approval_store=ApprovalStore(),
        evidence_sink=EvidenceSink(),
    )
    actor = env.chain[-1].principal_id
    return pdp, env, BudgetState(spec=_spec()), checker, actor


def _timed(history=10, pairs=8, ktuples=8, k=3, depth=0, iterations=300, warmup=30,
           pairs_in_envelope=False) -> dict:
    """Median and p99 (ms) of one admissibility decision at the given size.

    Each timed call admits one act, so the history grows by `iterations`
    during the measurement; the session is rebuilt every 50 calls (outside
    the timed region) to keep the history within 50 acts of its nominal size.
    """
    lat: list[float] = []
    n = 0
    while len(lat) < iterations:
        pdp, env, budget, checker, actor = _session(history, pairs, ktuples, k, depth,
                                                    pairs_in_envelope)
        for _ in range(50):
            action = ProposedAction(
                action_type="read", target_resource="docs:x", parameters={},
                actor_principal_id=actor, task_session_id="bench-session",
                policy_version="1.0", sensitivity_class="internal",
            )
            t0 = time.perf_counter()
            d = pdp.evaluate(action, env, budget, checker)
            t1 = time.perf_counter()
            if not d.admitted:
                raise SystemExit(f"ABORT: timed call not admitted: {d.denial_reasons}")
            n += 1
            if n > warmup:
                lat.append((t1 - t0) * 1000)
            if len(lat) >= iterations:
                break
    lat.sort()
    return {
        "p50_ms": statistics.median(lat),
        "p99_ms": lat[min(len(lat) - 1, int(0.99 * len(lat)))],
        "n": len(lat),
    }


def _narrowing(depth: int, repetitions: int = 200) -> dict:
    lat = []
    user = Principal("user:bench", ExecutionRole.AS_USER, SCOPE)
    for _ in range(repetitions):
        env = AuthorizationEnvelope(
            "bench", "bench-session", user, SCOPE, _spec(), expires_at=time.time() + 86400,
        )
        env.sign(KEY)
        t0 = time.perf_counter()
        for d in range(depth):
            env = env.narrow(Principal(f"agent:{d}", ExecutionRole.AS_AGENT, SCOPE), KEY)
        lat.append((time.perf_counter() - t0) * 1000)
    lat.sort()
    return {"total_p50_ms": statistics.median(lat), "per_hop_p50_ms": statistics.median(lat) / depth}


def _worker(args) -> int:
    seconds, = args
    pdp, env, budget, checker, actor = _session(10, 8, 8, 3, 0)
    action = ProposedAction(
        action_type="read", target_resource="docs:x", parameters={},
        actor_principal_id=actor, task_session_id="bench-session",
        policy_version="1.0", sensitivity_class="internal",
    )
    done = 0
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        if done and done % 50 == 0:
            pdp, env, budget, checker, actor = _session(10, 8, 8, 3, 0)
        if not pdp.evaluate(action, env, budget, checker).admitted:
            raise SystemExit("ABORT: worker call not admitted")
        done += 1
    return done


def _sessions(workers: int, seconds: float) -> dict:
    with mp.get_context("spawn").Pool(workers) as pool:
        counts = pool.map(_worker, [(seconds,)] * workers)
    total = sum(counts)
    return {"workers": workers, "decisions_per_s": total / seconds}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--quick", action="store_true")
    # Default to a rerun file so a rerun never overwrites the committed results.
    ap.add_argument("--output", default=str(OUT.with_name("scalability_rerun.json")))
    args = ap.parse_args()
    q = args.quick
    it = 60 if q else 300

    res: dict = {"history": [], "pairs": [], "pairs_env": [], "ktuples": [], "k": [], "depth": [],
                 "narrowing": [], "sessions": []}
    for h in ([10, 100] if q else [10, 100, 1000, 10000, 50000]):
        res["history"].append({"history": h, **_timed(history=h, iterations=it)})
        print("history", res["history"][-1], flush=True)
    for p in ([1, 100] if q else [1, 10, 100, 1000, 10000]):
        res["pairs"].append({"pairs": p, **_timed(pairs=p, iterations=it)})
        print("pairs", res["pairs"][-1], flush=True)
    for p in ([1, 100] if q else [1, 10, 100, 1000, 10000]):
        res["pairs_env"].append({"pairs": p, **_timed(pairs=p, iterations=it,
                                                       pairs_in_envelope=True)})
        print("pairs_env", res["pairs_env"][-1], flush=True)
    for n in ([1, 32] if q else [1, 8, 32, 128, 512]):
        res["ktuples"].append({"ktuples": n, **_timed(ktuples=n, history=100, iterations=it)})
        print("ktuples", res["ktuples"][-1], flush=True)
    for k in ([2, 6] if q else [2, 3, 4, 5, 6, 8]):
        res["k"].append({"k": k, **_timed(k=k, history=100, iterations=it)})
        print("k", res["k"][-1], flush=True)
    for d in ([1, 8] if q else [1, 2, 4, 8, 16, 32]):
        res["depth"].append({"depth": d, **_timed(depth=d, iterations=it)})
        res["narrowing"].append({"depth": d, **_narrowing(d, 50 if q else 200)})
        print("depth", res["depth"][-1], res["narrowing"][-1], flush=True)
    cpus = os.cpu_count() or 1
    for w in sorted({1, 2, 4, min(8, cpus), cpus} if not q else {1, 2}):
        res["sessions"].append(_sessions(w, 1.0 if q else 3.0))
        print("sessions", res["sessions"][-1], flush=True)

    cpu_model = platform.processor()
    try:  # Linux: the model name from /proc/cpuinfo
        cpu_model = next(line.split(":", 1)[1].strip()
                         for line in Path("/proc/cpuinfo").read_text().splitlines()
                         if line.startswith("model name"))
    except Exception:
        pass

    def _git(*a):
        try:
            return subprocess.check_output(["git", *a], cwd=str(ROOT),
                                           stderr=subprocess.DEVNULL).decode().strip()
        except Exception:
            return "unknown"

    res["host"] = {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_model": cpu_model,
        "git_commit": _git("rev-parse", "HEAD"),
        "git_dirty": bool(_git("status", "--porcelain")),
        "system": f"{platform.system()} {platform.release()}",
        "cpu_count": cpus,
        "quick": q,
        "iterations_per_point": it,
    }
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2) + "\n")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
