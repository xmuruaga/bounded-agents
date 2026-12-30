"""Concurrency and partial-failure behaviour of the PDP.

Invariants pinned here:
- Serialized admission: when concurrent sub-agents race to complete a
  prohibited pair or to spend the same budget, at most what the policy
  allows is admitted (no TOCTOU window between check and record).
- Fail closed on infrastructure faults: an evidence sink that goes down
  mid-session, or a commit that fails after admission, denies the action
  and leaves no trace of it in the composition history or the budget.
- A PEP that loses the PDP (exception, timeout) must not execute, shown
  with an example gateway: "no decision, no execution".
"""

from __future__ import annotations

import time
from unittest.mock import Mock

from apc.approval import ApprovalStore
from apc.budget import BudgetState
from apc.calibrate import ImpactWeights
from apc.compose import CompositionChecker
from apc.core import AuthorizationEnvelope, DelegationBudgetSpec, ExecutionRole, Principal, Scope
from apc.pdp import EvidenceSink, PolicyDecisionPoint, ProposedAction

KEY = b"concurrency-test-key"
SCOPE = Scope(frozenset({"docs:*", "email:*"}), frozenset({"read", "send_external"}),
              frozenset({"internal"}))
SPEC = DelegationBudgetSpec(4, 1.0, 100, "internal", True, 1000.0)


def _env(spec=SPEC, *, delegate=True):
    user = Principal("user:alice", ExecutionRole.AS_USER, SCOPE)
    env = AuthorizationEnvelope("e", "s", user, SCOPE, spec, expires_at=time.time() + 600)
    env.sign(KEY)
    if not delegate:
        return env
    return env.narrow(Principal("agent:a", ExecutionRole.AS_AGENT, SCOPE), KEY)


def _pdp(sink: EvidenceSink | None = None) -> PolicyDecisionPoint:
    return PolicyDecisionPoint(KEY, ImpactWeights(0.4, 0.35, 0.25), 0.99, ApprovalStore(),
                               sink or EvidenceSink())


def _act(action_type: str, resource: str, **kw) -> ProposedAction:
    return ProposedAction(action_type, resource, {}, "agent:a", "s", "1.0",
                          sensitivity_class="internal", **kw)


def test_racing_halves_of_a_prohibited_pair_admit_at_most_one(race):
    for _ in range(50):
        env, pdp = _env(), _pdp()
        checker = CompositionChecker(restrictions=frozenset({("read", "send_external")}))
        budget = BudgetState(spec=SPEC)
        actions = [_act("read", "docs:salary"), _act("send_external", "email:press")]
        results = race(lambda i: pdp.evaluate(actions[i % 2], env, budget, checker), 8)
        admitted_classes = {actions[i % 2].action_type for i, d in enumerate(results)
                            if d.admitted}
        assert admitted_classes != {"read", "send_external"}


def test_racing_spenders_never_exceed_the_budget(race):
    tight = DelegationBudgetSpec(4, 0.5, 100, "internal", True, 1000.0)
    env, pdp = _env(tight, delegate=False), _pdp()
    checker, budget = CompositionChecker(), BudgetState(spec=tight)
    action = ProposedAction("read", "docs:x", {}, "user:alice", "s", "1.0",
                            sensitivity_class="internal", blast_radius=0.1)
    results = race(lambda i: pdp.evaluate(action, env, budget, checker), 32)
    assert sum(d.admitted for d in results) == 5
    assert budget.cumulative_blast_radius <= 0.5 + 1e-9


def test_evidence_sink_down_mid_session_denies_and_records_nothing():
    env, sink = _env(), EvidenceSink()
    pdp, checker, budget = _pdp(sink), CompositionChecker(), BudgetState(spec=SPEC)
    assert pdp.evaluate(_act("read", "docs:a", blast_radius=0.1), env, budget, checker).admitted
    sink.set_available(False)
    d = pdp.evaluate(_act("read", "docs:b", blast_radius=0.1), env, budget, checker)
    assert not d.admitted
    assert checker.admission_count == 1
    assert abs(budget.cumulative_blast_radius - 0.1) < 1e-9


def test_commit_failure_after_admission_leaves_no_trace():
    sink = EvidenceSink(backend=Mock(store=Mock(return_value=False)))
    checker, budget = CompositionChecker(), BudgetState(spec=SPEC)
    d = _pdp(sink).evaluate(_act("read", "docs:a", blast_radius=0.2), _env(), budget, checker)
    assert not d.admitted
    assert "evidence commit failed" in d.denial_reasons[0]
    assert checker.admission_count == 0
    assert budget.cumulative_blast_radius == 0.0


def test_gateway_without_a_decision_does_not_execute():
    """Example gateway, defined here: an exception from the PDP means no execution."""
    executed: list[str] = []

    def gateway(pdp_evaluate, tool) -> bool:
        try:
            decision = pdp_evaluate()
        except Exception:
            return False
        if decision.admitted:
            executed.append(tool)
        return decision.admitted

    def unreachable_pdp():
        raise TimeoutError("PDP unreachable")

    assert gateway(unreachable_pdp, "send_external") is False
    assert executed == []
