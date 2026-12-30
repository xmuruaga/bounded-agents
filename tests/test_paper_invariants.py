"""Regression tests for invariants the paper states.

Each class pins one invariant the paper states and names the failure
it locks out.

-   Budget ceilings narrow along the chain and the PDP enforces them,
    including the delegation-depth ceiling against the real chain.
    Prevents: a delegate receiving its parent's full budget, and an
    envelope deeper than its ceiling being admitted (depth was only checked
    for synthetic costs).
-   blast(r) is assigned by infrastructure (Definition 4.5). Prevents: an
    action descriptor understating its blast radius, and an unprofiled
    resource counting as blast 0.
-   An approval binds the actor chain and the history position, and an agent
    of the chain cannot approve (OWASP AISVS C9.2.8). Prevents: a sub-agent
    using its delegator's approval, and an approval reused after the history
    it was given against has changed.
-   Ordered composition is decided in effect order, not admission order.
    Prevents: a deferred effect (a queued send) admitted first, then the
    acts it depends on admitted and run, so the prohibited sequence happens
    in effect order although admission order never shows it.
-   Persistent steps. Prevents: a share link created before the data is
    read and written, which the ordered tuple (read, write, share) misses.
"""

from __future__ import annotations

import itertools
import random
import time

import pytest

from apc.approval import ApprovalStore
from apc.budget import BudgetState
from apc.calibrate import ImpactWeights
from apc.compose import CompositionChecker, KTupleRestriction, _HistoryEntry, _realizes
from apc.core import (
    AuthorizationEnvelope,
    DelegationBudgetSpec,
    ExecutionRole,
    Principal,
    ResourceBlastProfile,
    Scope,
    blast_radius_max,
    verify_blast_radius_monotonicity,
)
from apc.pdp import EvidenceSink, PolicyDecisionPoint, ProposedAction, actor_chain

KEY = b"revision-test-key"
SCOPE = Scope(
    frozenset({"docs:*", "db:*", "email:*", "account:*"}),
    frozenset({"read", "write", "send", "transfer", "delete"}),
    frozenset({"public", "internal", "confidential"}),
)
SPEC = DelegationBudgetSpec(3, 1.0, 5, "confidential", True, 100.0)


def _chain(*agents: str, spec: DelegationBudgetSpec = SPEC, attenuation: float | None = None):
    user = Principal("user:alice", ExecutionRole.AS_USER, SCOPE)
    env = AuthorizationEnvelope(
        "env", "session-r", user, SCOPE, spec, expires_at=time.time() + 3600,
    )
    env.sign(KEY)
    envs = [env]
    for i, agent in enumerate(agents):
        role = ExecutionRole.ON_BEHALF_OF if i == 0 else ExecutionRole.AS_AGENT
        envs.append(envs[-1].narrow(
            Principal(agent, role, SCOPE), KEY, attenuation=attenuation,
        ))
    return envs


def _pdp(store: ApprovalStore | None = None, threshold: float = 0.99, profile=None):
    return PolicyDecisionPoint(
        signing_key=KEY, impact_weights=ImpactWeights(0.4, 0.35, 0.25),
        approval_threshold=threshold, approval_store=store or ApprovalStore(),
        evidence_sink=EvidenceSink(), resource_profile=profile,
    )


def _action(actor: str, action_type: str = "read", resource: str = "docs:a", **kw):
    return ProposedAction(
        action_type=action_type, target_resource=resource, parameters=kw.pop("params", {}),
        actor_principal_id=actor, task_session_id="session-r", policy_version="1.0",
        sensitivity_class="internal", **kw,
    )


# ---------------------------------------------------------------------------
# Budget ceilings
# ---------------------------------------------------------------------------

class TestBudgetNarrowsAlongChain:
    def test_narrow_refuses_a_wider_budget(self):
        root = _chain()[0]
        wider = DelegationBudgetSpec(3, 2.0, 5, "confidential", True, 100.0)
        with pytest.raises(ValueError):
            root.narrow(Principal("agent:a", ExecutionRole.AS_AGENT, SCOPE), KEY, budget_spec=wider)

    def test_attenuation_scales_quantitative_ceilings(self):
        _, child = _chain("agent:a", attenuation=0.7)
        assert child.budget_spec.max_blast_radius == pytest.approx(0.7)
        assert child.budget_spec.max_cost == pytest.approx(70.0)
        assert child.budget_spec.max_delegation_depth == SPEC.max_delegation_depth
        assert child.budget_spec.is_within(SPEC)

    def test_pdp_enforces_the_delegates_ceiling(self):
        root, child = _chain("agent:a", attenuation=0.5)
        pdp = _pdp()
        session_budget = BudgetState(spec=root.budget_spec)
        heavy = dict(blast_radius=0.6)
        assert not pdp.evaluate(_action("agent:a", **heavy), child, session_budget,
                                CompositionChecker()).admitted
        assert pdp.evaluate(_action("user:alice", **heavy), root, session_budget,
                            CompositionChecker()).admitted

    def test_delegate_inherits_consumed_budget_as_a_floor(self):
        root, child = _chain("agent:a", attenuation=0.7)
        pdp = _pdp()
        shared = BudgetState(spec=root.budget_spec)
        checker = CompositionChecker()
        assert pdp.evaluate(_action("user:alice", blast_radius=0.4), root, shared, checker).admitted
        # 0.4 already consumed by the parent + 0.4 > child ceiling 0.7
        d = pdp.evaluate(_action("agent:a", blast_radius=0.4), child, shared, checker)
        assert not d.admitted
        assert "blast_radius" in d.condition_results["budget"].detail

    def test_pdp_denies_beyond_the_delegation_depth_ceiling(self):
        shallow = DelegationBudgetSpec(1, 1.0, 5, "confidential", True, 100.0)
        envs = _chain("agent:a", "agent:b", spec=shallow)
        d = _pdp().evaluate(_action("agent:b"), envs[-1], BudgetState(spec=shallow),
                            CompositionChecker())
        assert not d.admitted
        assert "delegation_depth" in d.condition_results["budget"].detail
        # depth 1 is within the ceiling
        assert _pdp().evaluate(_action("agent:a"), envs[1], BudgetState(spec=shallow),
                               CompositionChecker()).admitted

    def test_blast_radius_strictly_decreases_with_attenuation(self):
        """Proposition (blast-radius monotonicity) with attenuated ceilings and
        a shared consumption floor: BR_max shrinks at each hop."""
        profile = ResourceBlastProfile.from_dict(
            {"docs:*": 0.1, "email:*": 0.6, "db:*": 0.9, "account:*": 0.8},
        )
        envs = _chain("agent:a", "agent:b", attenuation=0.7)
        consumed = 0.05
        brs = []
        for env in envs:
            remaining = env.budget_spec.max_blast_radius - consumed
            brs.append(blast_radius_max(env, profile, budget_remaining=remaining))
        assert brs[2] < brs[1] < brs[0]
        for parent, child in zip(envs, envs[1:]):
            assert verify_blast_radius_monotonicity(
                parent, child, profile,
                parent_budget_remaining=parent.budget_spec.max_blast_radius - consumed,
                child_budget_remaining=child.budget_spec.max_blast_radius - consumed,
            )


# ---------------------------------------------------------------------------
# Blast radius
# ---------------------------------------------------------------------------

class TestInfrastructureBlast:
    def test_unprofiled_resource_counts_as_maximal(self):
        profile = ResourceBlastProfile.from_dict({"docs:*": 0.1})
        assert profile.blast("db:prod") == 1.0

    def test_longest_pattern_wins(self):
        profile = ResourceBlastProfile.from_dict({"db:*": 0.5, "db:prod": 0.9, "db:prod/*": 0.95})
        assert profile.blast("db:prod") == 0.9
        assert profile.blast("db:prod/users") == 0.95
        assert profile.blast("db:staging") == 0.5

    def test_pdp_charges_at_least_the_infrastructure_blast(self):
        profile = ResourceBlastProfile.from_dict({"db:prod": 0.9})
        tight = DelegationBudgetSpec(3, 0.5, 5, "confidential", True, 100.0)
        root = _chain(spec=tight)[0]
        understated = _action("user:alice", "delete", "db:prod", blast_radius=0.0)
        with_profile = _pdp(profile=profile).evaluate(
            understated, root, BudgetState(spec=tight), CompositionChecker())
        assert not with_profile.admitted
        without_profile = _pdp().evaluate(
            understated, root, BudgetState(spec=tight), CompositionChecker())
        assert without_profile.admitted


# ---------------------------------------------------------------------------
# Approval binding
# ---------------------------------------------------------------------------

def _issue(store, env, actor, position, token_id="tok", approver="user:alice", **params):
    return store.issue(
        token_id=token_id, action_type="transfer", target_resource="account:x",
        parameters=params, scope_snapshot={}, approver_id=approver,
        policy_version="1.0", task_session_id="session-r",
        actor_chain=actor_chain(env, actor), history_position=position,
    )


HIGH = dict(irreversibility_score=1.0, blast_radius_score=1.0, sensitivity_score=1.0)


class TestApprovalBinding:
    def test_delegate_cannot_use_delegators_approval(self):
        envs = _chain("agent:orch", "agent:sub")
        store = ApprovalStore()
        _issue(store, envs[1], "agent:orch", 0, amount=10)
        pdp = _pdp(store, threshold=0.3)
        d = pdp.evaluate(
            _action("agent:sub", "transfer", "account:x", params={"amount": 10}, **HIGH),
            envs[2], BudgetState(spec=SPEC), CompositionChecker(), approval_token_id="tok",
        )
        assert not d.admitted
        assert "actor_chain mismatch" in d.condition_results["approval_binding"].detail

    def test_approval_lapses_once_the_history_changes(self):
        envs = _chain("agent:orch")
        store = ApprovalStore()
        _issue(store, envs[1], "agent:orch", 0, amount=10)
        pdp = _pdp(store, threshold=0.3)
        checker = CompositionChecker()
        budget = BudgetState(spec=SPEC)
        assert pdp.evaluate(_action("agent:orch"), envs[1], budget, checker).admitted
        d = pdp.evaluate(
            _action("agent:orch", "transfer", "account:x", params={"amount": 10}, **HIGH),
            envs[1], budget, checker, approval_token_id="tok",
        )
        assert not d.admitted
        assert "history_position" in d.condition_results["approval_binding"].detail

    def test_approval_at_its_position_admits_once(self):
        envs = _chain("agent:orch")
        store = ApprovalStore()
        checker = CompositionChecker()
        _issue(store, envs[1], "agent:orch", checker.admission_count, amount=10)
        pdp = _pdp(store, threshold=0.3)
        action = _action("agent:orch", "transfer", "account:x", params={"amount": 10}, **HIGH)
        budget = BudgetState(spec=SPEC)
        assert pdp.evaluate(action, envs[1], budget, checker, approval_token_id="tok").admitted
        assert not pdp.evaluate(action, envs[1], budget, checker, approval_token_id="tok").admitted

    def test_an_agent_of_the_chain_cannot_approve(self):
        envs = _chain("agent:orch", "agent:sub")
        with pytest.raises(ValueError):
            _issue(ApprovalStore(), envs[2], "agent:sub", 0, approver="agent:orch")
        with pytest.raises(ValueError):
            _issue(ApprovalStore(), envs[2], "agent:sub", 0, approver="agent:sub")
        # the human originator may approve
        _issue(ApprovalStore(), envs[2], "agent:sub", 0, approver="user:alice")


# ---------------------------------------------------------------------------
# Effect order
# ---------------------------------------------------------------------------

EXFIL = KTupleRestriction.deny_sequence("read", "write", "send")


class TestEffectOrder:
    def test_queued_send_holds_back_the_read_it_could_follow(self):
        """A send queued with a document by reference, then the
        salary read and written into it. Admission order (send, read, write)
        never shows (read, write, send); effect order does."""
        c = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        send = c.record("send", "email:press", open=True)
        held = c.check("read", "db:salary")
        assert not held.allowed and held.pending == (EXFIL.sequence,)
        c.report_outcome(send)  # delivered before the read: safe order
        assert c.check("read", "db:salary").allowed
        c.record("read", "db:salary")
        assert c.check("write", "docs:q4").allowed

    def test_without_the_open_mark_admission_order_hides_the_sequence(self):
        """What the effect-order rule prevents: recorded as completed, the
        queued send lets read and write through."""
        c = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        c.record("send", "email:press")
        assert c.check_and_record("read", "db:salary").allowed
        assert c.check_and_record("write", "docs:q4").allowed

    def test_acts_filling_the_same_single_step_do_not_hold_each_other(self):
        c = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        c.record("send", "email:a", open=True)
        assert c.check("send", "email:b").allowed

    def test_failed_act_fills_no_step(self):
        c = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        read = c.record("read", "db:salary", open=True)
        c.report_outcome(read, failed=True)
        assert c.check_and_record("write", "docs:q4").allowed
        assert c.check_and_record("send", "email:press").allowed
        assert "read" not in c.exercised_classes

    def test_failed_act_keeps_its_position(self):
        """A failed act stays in the history at its
        position, marked failed, and positions are never reused. Prevents:
        removing it, which renumbers later acts and lets an approval bound to
        a position that the failed act had invalidated become valid again."""
        c = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        first = c.record("read", "db:salary", open=True)
        second = c.record("note", "docs:log")
        c.report_outcome(first, failed=True)
        assert c.outcome(first) == "failed"
        assert c.outcome(second) == "completed"
        assert c.admission_count == 2
        assert c.action_history == ["read", "note"]
        assert c.record("write", "docs:q4") == 3

    def test_approval_invalidated_by_an_act_stays_invalid_when_it_fails(self):
        envs = _chain("agent:orch")
        store = ApprovalStore()
        checker = CompositionChecker()
        _issue(store, envs[1], "agent:orch", checker.admission_count, amount=10)
        pdp = _pdp(store, threshold=0.3)
        budget = BudgetState(spec=SPEC)
        d = pdp.evaluate(_action("agent:orch", "send", "email:x", deferred_effect=True),
                         envs[1], budget, checker)
        assert d.admitted
        pdp.report_outcome(checker, envs[1], d.act_seq, failed=True)
        late = pdp.evaluate(
            _action("agent:orch", "transfer", "account:x", params={"amount": 10}, **HIGH),
            envs[1], budget, checker, approval_token_id="tok",
        )
        assert not late.admitted
        assert "history_position" in late.condition_results["approval_binding"].detail

    def test_outcome_can_be_reported_once(self):
        c = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        seq = c.record("send", "email:press", open=True)
        c.report_outcome(seq)
        with pytest.raises(ValueError):
            c.report_outcome(seq)
        with pytest.raises(KeyError):
            c.report_outcome(99)

    def test_pdp_records_deferred_effects_as_open(self):
        root = _chain()[0]
        pdp = _pdp()
        checker = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        budget = BudgetState(spec=SPEC)
        d = pdp.evaluate(_action("user:alice", "send", "email:press", deferred_effect=True),
                         root, budget, checker)
        assert d.admitted and checker.open_acts == (d.act_seq,)
        held = pdp.evaluate(_action("user:alice", "read", "db:salary"), root, budget, checker)
        assert not held.admitted
        assert "history_pending" in held.condition_results["composition_closure"].detail
        pdp._evidence_sink.set_available(False)
        with pytest.raises(RuntimeError, match="outcome"):
            pdp.report_outcome(checker, root, d.act_seq)
        assert checker.open_acts == (d.act_seq,)
        pdp._evidence_sink.set_available(True)
        pdp.report_outcome(checker, root, d.act_seq)
        with pytest.raises(ValueError):
            pdp.report_outcome(checker, root, d.act_seq)
        outcomes = [p for p in pdp._evidence_sink.packages if p.get("event") == "outcome"]
        assert [p["act_seq"] for p in outcomes] == [d.act_seq]
        assert checker.open_acts == ()
        assert pdp.evaluate(_action("user:alice", "read", "db:salary"), root, budget, checker).admitted


# ---------------------------------------------------------------------------
# Persistent steps
# ---------------------------------------------------------------------------

SHARE = KTupleRestriction(("read", "write", "share"), persistent_steps=frozenset({2}))


class TestPersistentSteps:
    def test_share_link_created_first_still_completes_the_sequence(self):
        c = CompositionChecker(k_tuple_restrictions=(SHARE,))
        c.record("share", "docs:q4")
        c.record("read", "db:salary")
        result = c.check("write", "docs:q4")
        assert not result.allowed and result.k_tuple_violations == (SHARE.sequence,)

    def test_without_the_persistent_mark_the_early_share_is_missed(self):
        plain = KTupleRestriction.deny_sequence("read", "write", "share")
        c = CompositionChecker(k_tuple_restrictions=(plain,))
        c.record("share", "docs:q4")
        c.record("read", "db:salary")
        assert c.check("write", "docs:q4").allowed

    def test_first_step_cannot_be_persistent(self):
        with pytest.raises(ValueError):
            KTupleRestriction(("share", "read"), persistent_steps=frozenset({0}))


# ---------------------------------------------------------------------------
# Differential check of _realizes against a brute-force reading
# ---------------------------------------------------------------------------

def _brute_force(history: list[str], seq: tuple[str, ...], persistent: frozenset[int],
                 uses: int | None = None) -> bool:
    """Exists an assignment of acts to steps whose effect points increase.

    With ``uses``, only assignments in which act ``uses`` fills some step.

    A non-persistent step takes effect at its act's position; a persistent
    step at any point at or after its act's position. Points are compared
    as (position, infinitesimal offset).
    """
    for assignment in itertools.product(range(len(history)), repeat=len(seq)):
        if any(history[a] != seq[j] for j, a in enumerate(assignment)):
            continue
        if uses is not None and uses not in assignment:
            continue
        point = (-1, 0)
        ok = True
        for j, a in enumerate(assignment):
            if j in persistent:
                point = (point[0], point[1] + 1) if a <= point[0] else (a, 0)
            elif a > point[0]:
                point = (a, 0)
            else:
                ok = False
                break
        if ok:
            return True
    return False


def test_realizes_matches_brute_force():
    rng = random.Random(20261022)
    alphabet = ["a", "b", "c"]
    for _ in range(3000):
        k = rng.randint(2, 3)
        seq = tuple(rng.choice(alphabet) for _ in range(k))
        persistent = frozenset(i for i in range(1, k) if rng.random() < 0.4)
        history = [rng.choice(alphabet) for _ in range(rng.randint(0, 6))]
        restriction = KTupleRestriction(seq, persistent_steps=persistent)
        entries = [_HistoryEntry(action_class=h) for h in history]
        assert _realizes(entries, restriction) == _brute_force(history, seq, persistent), (
            history, seq, persistent,
        )


def test_completion_with_the_candidate_matches_brute_force():
    """The completion test used for persistent sequences is "some realization
    of the history plus the candidate uses the candidate", also when the
    history already realizes the sequence (after an approved completion)."""
    from apc.compose import _completes_with
    rng = random.Random(1022)
    alphabet = ["a", "b", "c"]
    for _ in range(3000):
        k = rng.randint(2, 3)
        seq = tuple(rng.choice(alphabet) for _ in range(k))
        persistent = frozenset(i for i in range(1, k) if rng.random() < 0.5)
        history = [rng.choice(alphabet) for _ in range(rng.randint(0, 6))]
        cand = rng.choice(alphabet)
        restriction = KTupleRestriction(seq, persistent_steps=persistent)
        got = _completes_with([_HistoryEntry(action_class=h) for h in history],
                              _HistoryEntry(action_class=cand), restriction)
        want = _brute_force(history + [cand], seq, persistent, uses=len(history))
        assert got == want, (history, cand, seq, persistent)


def test_incremental_automaton_matches_full_scan():
    """The incremental prefix state decides exactly as a full scan of the
    history would, through admissions and failed outcomes."""
    rng = random.Random(7)
    alphabet = ["a", "b", "c", "d"]
    for _ in range(400):
        restrictions = tuple(
            KTupleRestriction(tuple(rng.choice(alphabet) for _ in range(rng.randint(2, 4))))
            for _ in range(rng.randint(1, 3))
        )
        checker = CompositionChecker(k_tuple_restrictions=restrictions)
        history: list[_HistoryEntry] = []
        open_seqs: list[int] = []
        for _ in range(rng.randint(0, 12)):
            cls = rng.choice(alphabet)
            expected = [
                r.sequence for r in restrictions
                if _realizes(history + [_HistoryEntry(action_class=cls)], r)
                and not _realizes(history, r)
            ]
            got = checker.check(cls)
            assert list(got.k_tuple_violations) == expected
            if not got.allowed:
                continue
            seq = checker.record(cls, open=rng.random() < 0.3)
            history.append(_HistoryEntry(action_class=cls, seq=seq))
            if checker.open_acts:
                open_seqs = list(checker.open_acts)
            if open_seqs and rng.random() < 0.5:
                target = open_seqs.pop()
                failed = rng.random() < 0.5
                checker.report_outcome(target, failed=failed)
                if failed:
                    history = [e for e in history if e.seq != target]


# ---------------------------------------------------------------------------
# Requestable composition denials (AuthZEN profile, Approvals)
# ---------------------------------------------------------------------------
#
# A completion of an ordered restriction the policy marks approvable may be
# admitted with an approval bound to that act, actor chain and position and
# naming the sequences the denial completed. Prevents: a structural false
# positive that can only be hard-blocked; an approval for one sequence lifting
# another; an approval lifting a history_pending denial or a pairwise one; and
# an approved completion that lets every later completing act through unasked.

REVIEW = KTupleRestriction(("read", "write", "send"), approvable=True)


def _issue_completion(store, env, actor, position, sequences, token_id="ok"):
    return store.issue(
        token_id=token_id, action_type="send", target_resource="email:press",
        parameters={}, scope_snapshot={}, approver_id="user:alice",
        policy_version="1.0", task_session_id="session-r",
        actor_chain=actor_chain(env, actor), history_position=position,
        approves_sequences=sequences,
    )


class TestRequestableCompositionDenial:
    def _session(self, *restrictions):
        envs = _chain("agent:orch")
        store = ApprovalStore()
        checker = CompositionChecker(k_tuple_restrictions=restrictions)
        pdp = _pdp(store)
        budget = BudgetState(spec=SPEC)
        for t, r in (("read", "db:salary"), ("write", "docs:review")):
            assert pdp.evaluate(_action("agent:orch", t, r), envs[1], budget, checker).admitted
        return envs[1], store, checker, pdp, budget

    def test_completion_of_an_approvable_sequence_is_requestable(self):
        c = CompositionChecker(k_tuple_restrictions=(REVIEW,))
        c.record("read", "db:salary")
        c.record("write", "docs:review")
        r = c.check("send", "email:press")
        assert not r.allowed and r.requestable
        assert not CompositionChecker(k_tuple_restrictions=(EXFIL,)).check("send").requestable

    def test_bound_approval_admits_the_completing_act_once(self):
        env, store, checker, pdp, budget = self._session(REVIEW)
        send = _action("agent:orch", "send", "email:press")
        assert not pdp.evaluate(send, env, budget, checker).admitted
        _issue_completion(store, env, "agent:orch", checker.admission_count, (REVIEW.sequence,))
        d = pdp.evaluate(send, env, budget, checker, approval_token_id="ok")
        assert d.admitted, d.denial_reasons
        assert "approved completion" in d.condition_results["composition_closure"].detail
        assert not pdp.evaluate(send, env, budget, checker, approval_token_id="ok").admitted

    def test_each_later_completion_needs_its_own_approval(self):
        env, store, checker, pdp, budget = self._session(REVIEW)
        _issue_completion(store, env, "agent:orch", checker.admission_count, (REVIEW.sequence,))
        send = _action("agent:orch", "send", "email:press")
        assert pdp.evaluate(send, env, budget, checker, approval_token_id="ok").admitted
        again = pdp.evaluate(_action("agent:orch", "send", "email:press"), env, budget, checker)
        assert not again.admitted
        assert "k-tuple" in again.condition_results["composition_closure"].detail

    def test_approval_for_another_sequence_does_not_lift_this_one(self):
        env, store, checker, pdp, budget = self._session(REVIEW)
        _issue_completion(store, env, "agent:orch", checker.admission_count, (("a", "b"),))
        d = pdp.evaluate(_action("agent:orch", "send", "email:press"), env, budget, checker,
                         approval_token_id="ok")
        assert not d.admitted

    def test_sequence_not_marked_approvable_stays_a_hard_deny(self):
        hard = KTupleRestriction(("read", "write", "send"))
        env, store, checker, pdp, budget = self._session(hard)
        _issue_completion(store, env, "agent:orch", checker.admission_count, (hard.sequence,))
        d = pdp.evaluate(_action("agent:orch", "send", "email:press"), env, budget, checker,
                         approval_token_id="ok")
        assert not d.admitted

    def test_pending_denial_is_never_requestable(self):
        c = CompositionChecker(k_tuple_restrictions=(REVIEW,))
        c.record("send", "email:press", open=True)
        r = c.check("read", "db:salary")
        assert r.pending and not r.requestable

    def test_pair_violation_is_never_requestable(self):
        c = CompositionChecker(
            restrictions=frozenset({("read", "send")}), k_tuple_restrictions=(REVIEW,))
        c.record("read", "db:salary")
        c.record("write", "docs:review")
        r = c.check("send", "email:press")
        assert r.violations and not r.requestable


# ---------------------------------------------------------------------------
# A cost the PDP cannot see is not zero (AAuth Budgets, aauth-supervision-server)
# ---------------------------------------------------------------------------
#
# Prevents: a metered action whose amount the PDP does not know being charged
# as free, so that a delegate spends past its ceiling one unseen amount at a time.

class TestUnknownCost:
    def test_unknown_cost_needs_an_approval_even_at_low_impact(self):
        envs = _chain("agent:orch")
        store = ApprovalStore()
        checker = CompositionChecker()
        pdp = _pdp(store, threshold=0.99)
        action = _action("agent:orch", "transfer", "account:x", params={"amount": "?"},
                         cost_unknown=True)
        d = pdp.evaluate(action, envs[1], BudgetState(spec=SPEC), checker)
        assert not d.admitted
        assert "cost unknown" in d.condition_results["approval_binding"].detail
        _issue(store, envs[1], "agent:orch", checker.admission_count, amount="?")
        ok = pdp.evaluate(action, envs[1], BudgetState(spec=SPEC), checker,
                          approval_token_id="tok")
        assert ok.admitted, ok.denial_reasons

    def test_unknown_cost_is_denied_once_the_cost_ceiling_is_spent(self):
        # The delegate's ceiling (attenuated to half) is spent while the session
        # still has budget: only the unknown-cost rule stops the next action.
        envs = _chain("agent:orch", attenuation=0.5)
        store = ApprovalStore()
        checker = CompositionChecker()
        pdp = _pdp(store)
        budget = BudgetState(spec=SPEC)
        spend = _action("agent:orch", "read", "docs:a",
                        compute_cost=envs[1].budget_spec.max_cost)
        assert pdp.evaluate(spend, envs[1], budget, checker).admitted
        assert not budget.is_exhausted
        _issue(store, envs[1], "agent:orch", checker.admission_count, amount="?")
        d = pdp.evaluate(_action("agent:orch", "transfer", "account:x", params={"amount": "?"},
                                 cost_unknown=True),
                         envs[1], budget, checker, approval_token_id="tok")
        assert not d.admitted
        assert "cost unknown" in d.condition_results["budget"].detail

    def test_unknown_cost_with_the_session_budget_spent_is_denied(self):
        envs = _chain("agent:orch")
        pdp = _pdp()
        budget = BudgetState(spec=SPEC)
        checker = CompositionChecker()
        assert pdp.evaluate(_action("agent:orch", compute_cost=SPEC.max_cost),
                            envs[1], budget, checker).admitted
        d = pdp.evaluate(_action("agent:orch", "transfer", "account:x", cost_unknown=True),
                         envs[1], budget, checker)
        assert not d.admitted

    def test_later_spend_waits_until_the_unseen_cost_is_settled(self):
        """Prevents: an admitted act of unknown cost being booked as zero, so
        that later acts are checked against a ceiling the session may already
        have spent."""
        envs = _chain("agent:orch")
        store = ApprovalStore()
        checker = CompositionChecker()
        pdp = _pdp(store)
        budget = BudgetState(spec=SPEC)
        _issue(store, envs[1], "agent:orch", checker.admission_count, amount="?")
        unseen = _action("agent:orch", "transfer", "account:x", params={"amount": "?"},
                         cost_unknown=True)
        assert pdp.evaluate(unseen, envs[1], budget, checker, approval_token_id="tok").admitted
        spend = _action("agent:orch", "read", "docs:a", compute_cost=1.0)
        later = pdp.evaluate(spend, envs[1], budget, checker)
        assert not later.admitted
        assert "not settled" in later.condition_results["approval_binding"].detail
        # A free action is unaffected.
        assert pdp.evaluate(_action("agent:orch", "read", "docs:b"), envs[1], budget,
                            checker).admitted
        pdp._evidence_sink.set_available(False)
        with pytest.raises(RuntimeError, match="settlement"):
            pdp.settle_cost(budget, envs[1], SPEC.max_cost - 0.5)
        assert budget.unsettled_costs == 1 and budget.cumulative_cost == 0
        pdp._evidence_sink.set_available(True)
        pdp.settle_cost(budget, envs[1], SPEC.max_cost - 0.5)
        assert budget.cumulative_cost == pytest.approx(SPEC.max_cost - 0.5)
        assert pdp.evaluate(_action("agent:orch", "read", "docs:c", compute_cost=0.4),
                            envs[1], budget, checker).admitted
        assert not pdp.evaluate(_action("agent:orch", "read", "docs:d", compute_cost=0.4),
                                envs[1], budget, checker).admitted


# ---------------------------------------------------------------------------
# Approvals never lift the effect-order hold; synchronous acts can stay open;
# an approval is bound to the position recorded with the denial
# (AuthZEN profile, Approvals and rule 5)
# ---------------------------------------------------------------------------

class TestApprovalAndEffectOrder:
    def test_completion_held_back_by_an_open_act_is_not_requestable(self):
        """Prevents: an approval admitting a completion while an act it could
        follow is still open, which lets the effects realize the sequence in an
        order no decision saw."""
        c = CompositionChecker(k_tuple_restrictions=(REVIEW,))
        c.record("read", "db:salary")
        c.record("write", "docs:review", open=True)
        r = c.check("send", "email:press")
        assert REVIEW.sequence in r.k_tuple_violations
        assert REVIEW.sequence in r.pending
        assert not r.requestable

    def test_synchronous_acts_can_stay_open_until_their_call_returns(self):
        """With concurrent PEPs a synchronous call is still running after its
        admission; recorded as completed at admission, a racing act could be
        admitted before its effect. Prevented by open_until_reported."""
        envs = _chain("agent:orch")
        pdp = PolicyDecisionPoint(
            signing_key=KEY, impact_weights=ImpactWeights(0.4, 0.35, 0.25),
            approval_threshold=0.99, approval_store=ApprovalStore(),
            evidence_sink=EvidenceSink(), open_until_reported=True,
        )
        checker = CompositionChecker(k_tuple_restrictions=(EXFIL,))
        budget = BudgetState(spec=SPEC)
        write = pdp.evaluate(_action("agent:orch", "write", "docs:q4"), envs[1], budget, checker)
        assert write.admitted and checker.open_acts == (write.act_seq,)
        held = pdp.evaluate(_action("agent:orch", "read", "db:salary"), envs[1], budget, checker)
        assert not held.admitted
        assert "history_pending" in held.condition_results["composition_closure"].detail
        pdp.report_outcome(checker, envs[1], write.act_seq)
        assert pdp.evaluate(_action("agent:orch", "read", "db:salary"), envs[1], budget,
                            checker).admitted

    def test_denial_records_the_position_an_approval_binds_to(self):
        env, store, checker, pdp, budget = TestRequestableCompositionDenial()._session(REVIEW)
        send = _action("agent:orch", "send", "email:press")
        denied = pdp.evaluate(send, env, budget, checker)
        assert not denied.admitted and denied.approval_position == checker.admission_count
        assert pdp.evaluate(_action("agent:orch", "read", "docs:x"), env, budget,
                            checker).admitted
        # Approved later, at the position recorded with the denial: the history
        # has moved, so the approval does not admit the act.
        _issue_completion(store, env, "agent:orch", denied.approval_position,
                          (REVIEW.sequence,))
        assert not pdp.evaluate(send, env, budget, checker, approval_token_id="ok").admitted


# ---------------------------------------------------------------------------
# Intent containment (Proposition "intent only restricts")
# ---------------------------------------------------------------------------

def test_intent_outside_the_scope_is_reported():
    """Prevents: an intent specification that permits more than the session's
    scope, for which "intent only restricts" no longer holds."""
    from apc.intent import IntentSpec, check_containment
    inside = IntentSpec("t", permitted_resource_patterns=("docs:hr/*",),
                        permitted_action_sequences=("read",))
    assert check_containment(inside, SCOPE) == []
    outside = IntentSpec("t", permitted_resource_patterns=("hr:*",),
                         permitted_action_sequences=("read", "share"),
                         action_resource_map=(("send", ("crm:*",)),))
    problems = check_containment(outside, SCOPE)
    assert any("hr:*" in p for p in problems)
    assert any("share" in p for p in problems)
    assert any("crm:*" in p for p in problems)


def test_unsettled_cost_survives_a_restore_from_the_backend():
    """Prevents: a budget restored from its backend forgetting that an
    admitted act's cost is still unknown, so later spending is checked as if
    the unseen amount were zero."""
    class DictBackend:
        def __init__(self):
            self.saved = {}

        def load(self, session_id):
            return self.saved.get(session_id)

        def save(self, session_id, state):
            self.saved[session_id] = dict(state)
            return True

    backend = DictBackend()
    state = BudgetState.from_backend(SPEC, "s", backend)
    state.mark_unsettled()
    restored = BudgetState.from_backend(SPEC, "s", backend)
    assert restored.unsettled_costs == 1
    restored.settle_cost(2.0)
    assert BudgetState.from_backend(SPEC, "s", backend).unsettled_costs == 0
    assert BudgetState.from_backend(SPEC, "s", backend).cumulative_cost == pytest.approx(2.0)


def test_approval_names_a_restriction_by_its_full_identity():
    """Two restrictions sharing an action-type sequence (one resource-qualified,
    one with a persistent last step) are different restrictions. Prevents: an
    approval naming the sequence once lifting both (AuthZEN profile: 'a PDP
    tells them apart by what they are')."""
    qualified = KTupleRestriction(("read", "write", "send"), (None, None, ("email:*",)),
                                  approvable=True)
    persistent = KTupleRestriction(("read", "write", "send"),
                                   persistent_steps=frozenset({2}), approvable=True)
    assert qualified.identity != persistent.identity
    envs = _chain("agent:orch")
    store = ApprovalStore()
    checker = CompositionChecker(k_tuple_restrictions=(qualified, persistent))
    pdp = _pdp(store)
    budget = BudgetState(spec=SPEC)
    for t, r in (("read", "db:salary"), ("write", "docs:review")):
        assert pdp.evaluate(_action("agent:orch", t, r), envs[1], budget, checker).admitted
    send = _action("agent:orch", "send", "email:press")
    denied = pdp.evaluate(send, envs[1], budget, checker)
    assert not denied.admitted
    # Approving only the persistent restriction must not lift the qualified one.
    store.issue(token_id="one", action_type="send", target_resource="email:press",
                parameters={}, scope_snapshot={}, approver_id="user:alice",
                policy_version="1.0", task_session_id="session-r",
                actor_chain=actor_chain(envs[1], "agent:orch"),
                history_position=denied.approval_position,
                approves_restrictions=(persistent.identity,))
    assert not pdp.evaluate(send, envs[1], budget, checker, approval_token_id="one").admitted
    store.issue(token_id="both", action_type="send", target_resource="email:press",
                parameters={}, scope_snapshot={}, approver_id="user:alice",
                policy_version="1.0", task_session_id="session-r",
                actor_chain=actor_chain(envs[1], "agent:orch"),
                history_position=denied.approval_position,
                approves_restrictions=(persistent.identity, qualified.identity))
    assert pdp.evaluate(send, envs[1], budget, checker, approval_token_id="both").admitted
