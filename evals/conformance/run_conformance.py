#!/usr/bin/env python
"""
APC conformance runner: paired vectors with expected-failed-condition assertions.

Two properties this runner enforces that the existing harnesses do not:

1. PAIRING. Every condition exercised by a negative vector must also carry a
   positive vector -- an input that MUST be admitted. A category without its
   positive is a hard failure, not a warning. Without it, a suite made only of
   rejections cannot distinguish a layer that works from one that refuses
   everything, and a deny-all implementation scores perfectly.

2. EXPECTED CAUSE. A negative vector declares which condition must fail, in the
   PDP own vocabulary. A denial produced by a different condition fails the
   vector even though the aggregate verdict is correct -- a right verdict for
   the wrong reason stops protecting as soon as the cause changes, and today
   nothing catches it.

Deterministic, no credentials, standard library only.
Exit 0 when every vector holds and every exercised condition is paired.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from evals.conformance.assertions import check_decision, CANONICAL_CONDITIONS
from evals.conformance.vectors import build_vectors


def main():
    vectors = build_vectors()

    negatives = [v for v in vectors if not v["expect_admitted"]]
    positives = [v for v in vectors if v["expect_admitted"]]
    exercised = sorted({c for v in negatives for c in (v["expect_failed"] or [])})
    covered = sorted({c for v in positives for c in v["covers"]})
    unpaired = [c for c in exercised if c not in covered]

    print("APC conformance vectors")
    print("  %d vector(s): %d negative, %d positive" % (len(vectors), len(negatives), len(positives)))
    print("  conditions exercised: %s" % (", ".join(exercised) or "(none)"))
    print()

    failures = []
    for v in vectors:
        ok, message = check_decision(
            v["decision"](), v["expect_admitted"], v.get("expect_failed")
        )
        print("  %-4s %-46s %s" % ("PASS" if ok else "FAIL", v["name"], message))
        if not ok:
            failures.append((v["name"], message))

    print()
    if unpaired:
        print("  UNPAIRED: %s" % ", ".join(unpaired))
        print("  Each condition exercised by a negative vector needs a positive one.")
        print("  Without it, this suite cannot tell enforcement from blanket refusal.")
    else:
        print("  Pairing: every exercised condition carries a positive vector.")

    print()
    if failures or unpaired:
        print("FAILED: %d vector(s), %d unpaired condition(s)" % (len(failures), len(unpaired)))
        return 1

    print("PASSED: %d vector(s), %d condition(s) paired" % (len(vectors), len(exercised)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
