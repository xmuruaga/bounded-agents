#!/usr/bin/env python
"""
Expected-failed-condition assertions for APC conformance vectors.

The evaluation harnesses assert on ``decision.admitted`` and read
``decision.denial_reasons``. Neither pins the CAUSE: a denial for the wrong
reason satisfies the aggregate blocked/admitted check, and free-form reason
strings carry interpolated values, so they cannot be asserted on directly.

``AdmissibilityDecision.condition_results`` already carries what is needed --
a mapping keyed by the PDP own condition names, each with ``passed: bool``.
This module asserts on that mapping. It introduces no new vocabulary: the
names below are read from the PDP, and an unknown name is refused rather
than guessed.

Standard library only.
"""

# The PDP condition vocabulary, as emitted by apc/pdp.py. A vector may only
# name conditions from this set; anything else is a spelling this repository
# does not define, and is refused rather than silently accepted.
CANONICAL_CONDITIONS = (
    "identity_binding",
    "scope_attenuation",
    "context_binding",
    "approval_binding",
    "evidence_commitment",
    "composition_closure",
    "budget",
    "intent_binding",
    "parameter_validation",
)


def failed_conditions(decision):
    """Conditions that actually failed, sorted, in the PDP own vocabulary."""
    return sorted(
        name for name, result in decision.condition_results.items()
        if not result.passed
    )


def check_decision(decision, expect_admitted, expect_failed=None):
    """Check a decision against an expected verdict and, optionally, an expected cause.

    ``expect_failed=None`` asserts the verdict only -- the reason-agnostic mode,
    for conditions whose structured results are not yet consistent across paths.

    Returns ``(ok, message)``. The message names what was expected and what was
    observed, so a failure is actionable without re-running under a debugger.
    """
    if decision.admitted != expect_admitted:
        return False, "verdict: expected admitted=%s, observed admitted=%s" % (
            expect_admitted, decision.admitted,
        )

    if expect_admitted:
        return True, "admitted, as expected"

    if expect_failed is None:
        return True, "denied; cause not asserted (reason-agnostic vector)"

    unknown = [n for n in expect_failed if n not in CANONICAL_CONDITIONS]
    if unknown:
        return False, "unknown condition name(s) %s -- not in the PDP vocabulary" % (
            ", ".join(repr(n) for n in unknown),
        )

    observed = failed_conditions(decision)
    expected = sorted(expect_failed)
    if observed != expected:
        return False, "RIGHT VERDICT, WRONG REASON: expected %s, observed %s" % (
            expected, observed,
        )

    return True, "denied by %s, as expected" % ", ".join(observed)
