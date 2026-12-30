"""An unprofiled resource is charged the maximum when a resource profile is configured.

Invariant (Sections 4.3 and 4.7, fail closed): with a resource profile, a
resource that matches no key counts as blast 1, so it is never cheaper than a
profiled one, and the PDP charges that amount to the session's consumption.

Prevents: a profile whose default for unknown resources is 0, under which an
action on a resource nobody profiled would be charged nothing and could be
repeated without touching the blast-radius ceiling.
"""

from __future__ import annotations

import time

from apc.approval import ApprovalStore
from apc.budget import BudgetState
from apc.calibrate import ImpactWeights
from apc.compose import CompositionChecker
from apc.core import (
    AuthorizationEnvelope,
    DelegationBudgetSpec,
    ExecutionRole,
    Principal,
    ResourceBlastProfile,
    Scope,
)
from apc.pdp import EvidenceSink, PolicyDecisionPoint, ProposedAction

KEY = b"unprofiled-charge-test"
SCOPE = Scope(
    frozenset({"docs:*", "db:*"}),
    frozenset({"read", "delete"}),
    frozenset({"internal"}),
)
SPEC = DelegationBudgetSpec(3, 10.0, 5, "internal", True, 100.0)


def _setup(profile: ResourceBlastProfile):
    user = Principal("user:alice", ExecutionRole.AS_USER, SCOPE)
    env = AuthorizationEnvelope("env", "s", user, SCOPE, SPEC, expires_at=time.time() + 3600)
    env.sign(KEY)
    pdp = PolicyDecisionPoint(
        signing_key=KEY, impact_weights=ImpactWeights(0.4, 0.35, 0.25),
        approval_threshold=0.99, approval_store=ApprovalStore(),
        evidence_sink=EvidenceSink(), resource_profile=profile,
    )
    return env, pdp


def _act(resource: str) -> ProposedAction:
    # The request declares no blast at all: the charge must come from the profile.
    return ProposedAction(
        action_type="read", target_resource=resource, parameters={},
        actor_principal_id="user:alice", task_session_id="s", policy_version="1.0",
        sensitivity_class="internal", blast_radius=0.0,
    )


def test_profile_default_for_unknown_resources_is_one():
    # Constructed without an explicit default: the class default is what counts.
    profile = ResourceBlastProfile(_weights=(("docs:*", 0.1),))
    assert profile.blast("db:unprofiled") == 1.0


def test_pdp_charges_an_unprofiled_resource_one():
    profile = ResourceBlastProfile(_weights=(("docs:*", 0.1),))
    env, pdp = _setup(profile)
    budget = BudgetState(spec=SPEC)
    d = pdp.evaluate(_act("db:unprofiled"), env, budget, CompositionChecker())
    assert d.admitted
    assert budget.cumulative_blast_radius == 1.0
    d = pdp.evaluate(_act("docs:a"), env, budget, CompositionChecker())
    assert d.admitted
    assert abs(budget.cumulative_blast_radius - 1.1) < 1e-9
