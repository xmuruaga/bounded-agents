#!/usr/bin/env python
"""
Paired conformance vectors: each negative carries a positive that MUST be admitted.

Vectors reuse the delegation harness constructors (``make_pdp``, ``make_chain``)
rather than defining a parallel fixture set. A fixture built from the same
assumptions as the control it exercises cannot fail on those assumptions.

Each vector declares:
  name             what it exercises, in one line
  expect_admitted  the verdict the PDP must return
  expect_failed    the condition that must be the cause (negatives only);
                   None means reason-agnostic -- verdict asserted, cause not
  covers           the conditions a positive vector pairs with (positives only)
  decision         a zero-argument callable producing an AdmissibilityDecision
"""

from apc.core import DelegationBudgetSpec, Scope
from apc.budget import ActionCost, BudgetState
from apc.compose import CompositionChecker
from apc.intent import IntentChecker, IntentSpec
from apc.pdp import ProposedAction
from evals.delegation.run_delegation import make_pdp, make_chain


def _budget():
    return DelegationBudgetSpec(
        max_delegation_depth=4, max_blast_radius=0.3,
        max_irreversible_effects=2, max_sensitivity_class="internal",
        cross_domain_composition=False, max_cost=100.0,
    )


def _scope(actions, resources):
    return Scope(
        resources=frozenset(resources),
        actions=frozenset(actions),
        data_classifications=frozenset(["public", "internal"]),
        composition_restrictions=frozenset(),
    )


def _evaluate(action, scopes, budget=None, restrictions=frozenset(), consume=()):
    budget = budget or _budget()
    _, envelopes = make_chain(len(scopes) - 1, scopes, budget)
    pdp = make_pdp()
    state = BudgetState(spec=budget)
    for cost in consume:
        state.consume(cost)
    return pdp.evaluate(action, envelopes[-1], state, CompositionChecker(restrictions=restrictions))


def _action(action_type="read", resource="doc:report", sensitivity="internal",
            irreversible_effects=0, blast_radius=0.0):
    return ProposedAction(
        action_type=action_type, target_resource=resource, parameters={},
        actor_principal_id="agent:hop-1", task_session_id="session-test",
        policy_version="1.0", sensitivity_class=sensitivity,
        irreversible_effects=irreversible_effects, blast_radius=blast_radius,
    )


def _evaluate_sequence(actions, scopes, restrictions):
    """Evaluate actions in order against ONE composition checker; return the last decision."""
    budget = _budget()
    _, envelopes = make_chain(len(scopes) - 1, scopes, budget)
    pdp = make_pdp()
    state = BudgetState(spec=budget)
    comp = CompositionChecker(restrictions=restrictions)
    decision = None
    for action in actions:
        decision = pdp.evaluate(action, envelopes[-1], state, comp)
    return decision


def _evaluate_intent(action, scopes, spec):
    budget = _budget()
    _, envelopes = make_chain(len(scopes) - 1, scopes, budget)
    pdp = make_pdp()
    state = BudgetState(spec=budget)
    return pdp.evaluate(action, envelopes[-1], state,
                        CompositionChecker(restrictions=frozenset()),
                        intent_checker=IntentChecker(spec))


def build_vectors():
    """Return the vector list. Every exercised condition is paired."""
    wide = _scope(["read", "write"], ["doc:report", "doc:notes"])
    narrow = _scope(["read"], ["doc:report"])

    return [
        # ── scope_attenuation ────────────────────────────────────────────
        {
            "name": "scope: resource outside narrowed scope",
            "expect_admitted": False,
            "expect_failed": ["scope_attenuation"],
            "decision": lambda: _evaluate(_action(resource="email:inbox"), [wide, narrow]),
        },
        {
            "name": "scope: resource inside narrowed scope (positive)",
            "expect_admitted": True,
            "covers": ["scope_attenuation"],
            "decision": lambda: _evaluate(_action(resource="doc:report"), [wide, narrow]),
        },
        # ── budget ───────────────────────────────────────────────────────
        {
            "name": "budget: irreversible effects exceed the declared cap",
            "expect_admitted": False,
            "expect_failed": ["budget"],
            "decision": lambda: _evaluate(
                _action(irreversible_effects=1), [wide, narrow],
                consume=[ActionCost(blast_radius=0.1, irreversible_effects=2,
                                    sensitivity_class="internal")],
            ),
        },
        {
            "name": "budget: same action within the cap (positive)",
            "expect_admitted": True,
            "covers": ["budget"],
            "decision": lambda: _evaluate(_action(), [wide, narrow]),
        },
        # ── context_binding ──────────────────────────────────────────────
        {
            "name": "context: task_session_id does not match the envelope",
            "expect_admitted": False,
            "expect_failed": ["context_binding"],
            "decision": lambda: _evaluate(
                ProposedAction(
                    action_type="read", target_resource="doc:report", parameters={},
                    actor_principal_id="agent:hop-1", task_session_id="session-other",
                    policy_version="1.0", sensitivity_class="internal",
                ),
                [wide, narrow],
            ),
        },
        {
            "name": "context: matching session id (positive)",
            "expect_admitted": True,
            "covers": ["context_binding"],
            "decision": lambda: _evaluate(_action(), [wide, narrow]),
        },
        # ── identity_binding ─────────────────────────────────────────────
        {
            "name": "identity: actor absent from the principal chain",
            "expect_admitted": False,
            "expect_failed": ["identity_binding"],
            "decision": lambda: _evaluate(
                ProposedAction(
                    action_type="read", target_resource="doc:report", parameters={},
                    actor_principal_id="agent:outsider", task_session_id="session-test",
                    policy_version="1.0", sensitivity_class="internal",
                ),
                [wide, narrow],
            ),
        },
        {
            "name": "identity: actor present in the chain (positive)",
            "expect_admitted": True,
            "covers": ["identity_binding"],
            "decision": lambda: _evaluate(_action(), [wide, narrow]),
        },
    
        # -- composition_closure (C2b) --------------------------------------
        {
            "name": "composition: forbidden pair completed in sequence",
            "expect_admitted": False,
            "expect_failed": ["composition_closure"],
            "decision": lambda: _evaluate_sequence(
                [_action(action_type="read", resource="doc:report"),
                 _action(action_type="send", resource="doc:report")],
                [_scope(["read", "send"], ["doc:report"])] * 2,
                restrictions=frozenset({("read", "send")}),
            ),
        },
        {
            "name": "composition: same restriction, pair not completed (positive)",
            "expect_admitted": True,
            "covers": ["composition_closure"],
            "decision": lambda: _evaluate_sequence(
                [_action(action_type="read", resource="doc:report"),
                 _action(action_type="read", resource="doc:report")],
                [_scope(["read", "send"], ["doc:report"])] * 2,
                restrictions=frozenset({("read", "send")}),
            ),
        },
        # -- intent_binding (C6) --------------------------------------------
        # The action stays INSIDE the scope so that only the intent can deny:
        # otherwise a scope denial would satisfy the verdict for the wrong reason.
        {
            "name": "intent: in-scope resource outside declared intent",
            "expect_admitted": False,
            "expect_failed": ["intent_binding"],
            "decision": lambda: _evaluate_intent(
                _action(resource="doc:notes"),
                [_scope(["read", "write"], ["doc:report", "doc:notes"])] * 2,
                IntentSpec(task_objective="summarise the report",
                           permitted_resource_patterns=("doc:report",)),
            ),
        },
        {
            "name": "intent: resource inside declared intent (positive)",
            "expect_admitted": True,
            "covers": ["intent_binding"],
            "decision": lambda: _evaluate_intent(
                _action(resource="doc:report"),
                [_scope(["read", "write"], ["doc:report", "doc:notes"])] * 2,
                IntentSpec(task_objective="summarise the report",
                           permitted_resource_patterns=("doc:report",)),
            ),
        },
    ]
