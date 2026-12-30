"""Regression tests for composition, history and approval invariants.

Each test pins one invariant the paper states and names the failure it prevents.

S1  One composition set per session (Theorem "composition soundness", iii).
    Prevents: a principal whose envelope carries a pair the session's
    checker does not hold being checked against a smaller set.
S2  An admission decided on a stale view of the history is refused
    (Section 5.5). Prevents: two PDP instances sharing one session's
    checker and budget admitting both halves of a prohibited pair, or
    exceeding the ceiling, by interleaving check and record.
S3  Pairs are unordered, so an intent override lifts a pair in either
    orientation; a restriction named with explicit all-None qualifiers has
    the identity of the unqualified one.
S4  Every principal of a chain is a distinct identity (Definition "principal
    chain"). Prevents: a repeated identity at a deeper position presenting
    an approval issued for the shallower one.
S5  Only a configured approver can approve (C4). Prevents: a sibling agent
    of the same session, outside the requesting chain, approving its act.
S6  An approval token is consumed only by the admission that used it.
S7  A restriction no mapped tool can exercise is reported.
"""

from __future__ import annotations

import threading
import time

import pytest

from apc.approval import ApprovalStore
from apc.budget import BudgetState
from apc.calibrate import ImpactWeights
from apc.compose import CompositionChecker, KTupleRestriction, StalePositionError
from apc.core import (
    AuthorizationEnvelope, DelegationBudgetSpec, ExecutionRole, Principal, Scope,
)
from apc.pdp import EvidenceSink, PolicyDecisionPoint, ProposedAction, actor_chain

KEY = b"session-test-key"
SCOPE = Scope(
    frozenset({"docs:*", "email:*"}),
    frozenset({"read", "send", "write"}),
    frozenset({"public", "internal"}),
)
SPEC = DelegationBudgetSpec(3, 1.0, 5, "internal", True, 100.0)


def _env(scope: Scope = SCOPE, spec: DelegationBudgetSpec = SPEC) -> AuthorizationEnvelope:
    user = Principal("user:alice", ExecutionRole.AS_USER, scope)
    env = AuthorizationEnvelope("env", "session-c", user, scope, spec,
                                expires_at=time.time() + 3600)
    env.sign(KEY)
    return env


def _pdp(store: ApprovalStore | None = None, threshold: float = 0.99) -> PolicyDecisionPoint:
    return PolicyDecisionPoint(
        signing_key=KEY, impact_weights=ImpactWeights(0.4, 0.35, 0.25),
        approval_threshold=threshold, approval_store=store or ApprovalStore(),
        evidence_sink=EvidenceSink(),
    )


def _act(action_type: str, resource: str, actor: str = "user:alice", **kw) -> ProposedAction:
    return ProposedAction(action_type, resource, {}, actor, "session-c", "1.0", **kw)


# --- S1 -----------------------------------------------------------------------

def test_envelope_pairs_the_session_does_not_hold_are_denied():
    scope = Scope(SCOPE.resources, SCOPE.actions, SCOPE.data_classifications,
                  composition_restrictions=frozenset({("read", "send")}))
    env = _env(scope)
    smaller = CompositionChecker(restrictions=frozenset())
    d = _pdp().evaluate(_act("read", "docs:a"), env, BudgetState(spec=SPEC), smaller)
    assert not d.admitted
    assert "composition set" in d.denial_reasons[0]
    held = CompositionChecker(restrictions=frozenset({("send", "read")}))  # either orientation
    d = _pdp().evaluate(_act("read", "docs:a"), env, BudgetState(spec=SPEC), held)
    assert d.admitted


# --- S2 -----------------------------------------------------------------------

def test_record_refuses_a_taken_position():
    checker = CompositionChecker()
    assert checker.record("read", "docs:a", at=0) == 1
    with pytest.raises(StalePositionError):
        checker.record("send", "email:x", at=0)
    assert checker.admission_count == 1

    # A PDP whose decision was taken on a view another PDP has since advanced
    # refuses before writing admission evidence: the chain holds the denial only.
    class _AdvancedWhileDeciding(CompositionChecker):
        reads = 0

        @property
        def admission_count(self):
            self.reads += 1
            return 0 if self.reads == 1 else 1

    stale = _AdvancedWhileDeciding()
    pdp = _pdp()
    d = pdp.evaluate(_act("read", "docs:a"), _env(), BudgetState(spec=SPEC), stale)
    assert not d.admitted and "stale view" in d.denial_reasons[0]
    assert [p["admitted"] for p in pdp._evidence_sink._packages] == [False]


def test_two_pdps_sharing_a_session_never_admit_both_halves_of_a_pair():
    both = 0
    for _ in range(200):
        checker = CompositionChecker(restrictions=frozenset({("read", "send")}))
        budget = BudgetState(spec=SPEC)
        env = _env()
        pdps = [_pdp(), _pdp()]
        results = [None, None]
        barrier = threading.Barrier(2)

        def run(i, action):
            barrier.wait()
            results[i] = pdps[i].evaluate(action, env, budget, checker)

        threads = [threading.Thread(target=run, args=(0, _act("read", "docs:a"))),
                   threading.Thread(target=run, args=(1, _act("send", "email:x")))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        if results[0].admitted and results[1].admitted:
            both += 1
        assert checker.admission_count == sum(r.admitted for r in results)
    assert both == 0


def test_two_pdps_sharing_a_session_never_exceed_the_ceiling():
    spec = DelegationBudgetSpec(3, 1.0, 5, "internal", True, 100.0)
    for _ in range(100):
        checker = CompositionChecker()
        budget = BudgetState(spec=spec)
        env = _env(spec=spec)
        pdps = [_pdp() for _ in range(4)]
        barrier = threading.Barrier(4)
        admitted = []

        def run(i):
            barrier.wait()
            d = pdps[i].evaluate(_act("read", "docs:a", blast_radius=0.4), env, budget, checker)
            admitted.append(d.admitted)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert budget.cumulative_blast_radius <= spec.max_blast_radius + 1e-9
        assert sum(admitted) == checker.admission_count


# --- S3 -----------------------------------------------------------------------

def test_an_override_lifts_a_pair_in_either_orientation():
    checker = CompositionChecker(restrictions=frozenset({("read", "send")}),
                                 composition_overrides=frozenset({("send", "read")}))
    checker.record("read", "docs:a")
    assert checker.check("send", "email:x").allowed


def test_explicit_none_qualifiers_have_the_unqualified_identity():
    plain = KTupleRestriction(("read", "send"))
    explicit = KTupleRestriction(("read", "send"), resource_qualifiers=(None, None))
    assert plain.identity == explicit.identity == (("read", "send"), (), ())
    qualified = KTupleRestriction(("read", "send"), resource_qualifiers=(None, ("email:*",)))
    assert qualified.identity != plain.identity


# --- S4 -----------------------------------------------------------------------

def test_a_principal_cannot_appear_twice_in_a_chain():
    env = _env()
    a = env.narrow(Principal("agent:a", ExecutionRole.ON_BEHALF_OF, SCOPE), KEY)
    b = a.narrow(Principal("agent:b", ExecutionRole.AS_AGENT, SCOPE), KEY)
    with pytest.raises(ValueError, match="already in the chain"):
        b.narrow(Principal("agent:a", ExecutionRole.AS_AGENT, SCOPE), KEY)


# --- S5 -----------------------------------------------------------------------

def test_only_a_configured_approver_can_issue():
    env = _env()
    a = env.narrow(Principal("agent:a", ExecutionRole.ON_BEHALF_OF, SCOPE), KEY)
    store = ApprovalStore(approvers={"user:alice"})
    chain = actor_chain(a, "agent:a")
    with pytest.raises(ValueError, match="not a configured approver"):
        # A sibling agent of the session, outside the requesting chain.
        store.issue("t1", "send", "email:x", {}, {}, "agent:sibling", "1.0", "session-c",
                    actor_chain=chain, history_position=0)
    store.issue("t2", "send", "email:x", {}, {}, "user:alice", "1.0", "session-c",
                actor_chain=chain, history_position=0)
    assert store.get("t2") is not None


# --- S6 -----------------------------------------------------------------------

def test_a_token_is_consumed_only_by_the_admission_that_used_it():
    env = _env()
    store = ApprovalStore()
    pdp = _pdp(store, threshold=0.5)
    budget = BudgetState(spec=SPEC)
    checker = CompositionChecker()
    high = _act("send", "email:x", irreversibility_score=0.9, blast_radius_score=0.9,
                sensitivity_score=0.9)
    store.issue("tok", "send", "email:x", {}, {}, "user:alice", "1.0", "session-c",
                actor_chain=actor_chain(env, "user:alice"), history_position=0)
    # An unrelated low-impact act naming the token does not use it.
    d = pdp.evaluate(_act("read", "docs:a"), env, budget, checker, approval_token_id="tok")
    assert d.admitted
    assert store.get("tok") is not None and store.get("tok").status.value == "granted"
    # The approved act, at the position the token was issued for, cannot be
    # admitted now (the history moved), and the token is still unconsumed.
    d = pdp.evaluate(high, env, budget, checker, approval_token_id="tok")
    assert not d.admitted
    assert store.get("tok").status.value == "granted"


# --- S7: a restriction no mapped tool can exercise is reported ---------------

def test_liveness_reports_restrictions_no_tool_can_exercise():
    from apc.compose import check_liveness
    mapped = {"read", "send_external", "write"}
    problems = check_liveness(
        mapped,
        restrictions={("read", "send_external"), ("read_sensitive", "send_external")},
        k_tuple_restrictions=(KTupleRestriction(("read", "write", "send_external")),
                              KTupleRestriction(("read_sensitive", "write", "share"))),
    )
    assert problems == [
        "pair ('read_sensitive', 'send_external'): no tool maps to read_sensitive",
        "ordered restriction ('read_sensitive', 'write', 'share'): no tool maps to read_sensitive, share",
    ]
    assert check_liveness(mapped, restrictions={("read", "send_external")}) == []
