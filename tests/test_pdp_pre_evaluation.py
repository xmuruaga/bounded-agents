"""Revocation and rate limiting deny before evaluation (Rules 10 and 11).

Each test pins that the denial is decided before any condition is evaluated:
the act is denied with its own reason, no evidence package is committed and
the budget is not touched. Prevents: either check removed, or moved after
evaluation, so that a revoked envelope or a principal over its rate is
admitted, or is evaluated and leaves evidence of an act it should never have
reached.
"""

from __future__ import annotations

import time

from apc.approval import ApprovalStore
from apc.budget import BudgetState
from apc.calibrate import ImpactWeights
from apc.compose import CompositionChecker
from apc.core import (
    AuthorizationEnvelope, DelegationBudgetSpec, ExecutionRole, Principal, Scope,
)
from apc.pdp import (
    EvidenceSink, PolicyDecisionPoint, ProposedAction, RateLimiter, RevocationRegistry,
)

KEY = b"pre-evaluation-test-key"
SCOPE = Scope(frozenset({"docs:*"}), frozenset({"read"}), frozenset({"public", "internal"}))
SPEC = DelegationBudgetSpec(3, 1.0, 5, "internal", True, 100.0)


def _env() -> AuthorizationEnvelope:
    user = Principal("user:alice", ExecutionRole.AS_USER, SCOPE)
    env = AuthorizationEnvelope("env-pre", "session-pre", user, SCOPE, SPEC,
                                expires_at=time.time() + 3600)
    env.sign(KEY)
    return env


def _pdp(sink: EvidenceSink, **kw) -> PolicyDecisionPoint:
    return PolicyDecisionPoint(
        signing_key=KEY, impact_weights=ImpactWeights(0.4, 0.35, 0.25),
        approval_threshold=0.99, approval_store=ApprovalStore(), evidence_sink=sink, **kw,
    )


def _act() -> ProposedAction:
    return ProposedAction("read", "docs:a", {}, "user:alice", "session-pre", "1.0")


def test_the_act_is_admitted_without_revocation_or_rate_limit():
    # Control: the act the two tests below deny is otherwise admissible and leaves evidence.
    sink = EvidenceSink()
    d = _pdp(sink).evaluate(_act(), _env(), BudgetState(spec=SPEC), CompositionChecker())
    assert d.admitted
    assert len(sink.packages) == 1


def test_a_revoked_envelope_is_denied_before_evaluation_and_leaves_no_evidence():
    sink, registry, env = EvidenceSink(), RevocationRegistry(), _env()
    registry.revoke(env.envelope_id, reason="test")
    budget = BudgetState(spec=SPEC)
    blast, cost = budget.remaining_blast_radius, budget.remaining_cost
    d = _pdp(sink, revocation_registry=registry).evaluate(_act(), env, budget, CompositionChecker())
    assert not d.admitted
    assert d.denial_reasons == [f"envelope '{env.envelope_id}' has been revoked"]
    assert sink.packages == []
    assert (budget.remaining_blast_radius, budget.remaining_cost) == (blast, cost)


def test_a_principal_over_its_rate_is_denied_before_evaluation_and_leaves_no_evidence():
    sink, env = EvidenceSink(), _env()
    pdp = _pdp(sink, rate_limiter=RateLimiter(max_evaluations=1, window_seconds=60.0))
    budget, checker = BudgetState(spec=SPEC), CompositionChecker()
    assert pdp.evaluate(_act(), env, budget, checker).admitted
    committed = len(sink.packages)
    blast, cost = budget.remaining_blast_radius, budget.remaining_cost
    d = pdp.evaluate(_act(), env, budget, checker)
    assert not d.admitted
    assert d.denial_reasons[0].startswith("rate_limit_exceeded:")
    assert len(sink.packages) == committed
    assert (budget.remaining_blast_radius, budget.remaining_cost) == (blast, cost)
