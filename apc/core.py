"""
apc.core — Authorization Envelope lifecycle, scope algebra, principal chain.

Implements Definition 4.1 (Authorization Scope), Definition 4.2 (Principal Chain),
Definition 4.3 (Delegation Budget), Definition 4.4 (Scoped Principal),
Definition 4.5 (Blast Radius), and Proposition 4.7 (Blast Radius Monotonicity).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, field
from enum import Enum


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class EnvelopeSealedError(Exception):
    """Raised when attempting to modify a signed (sealed) envelope."""


# ---------------------------------------------------------------------------
# Resource Hierarchy — hierarchical resource matching for scope checks
# ---------------------------------------------------------------------------

def resource_matches(pattern: str, resource: str) -> bool:
    """Hierarchical resource matching for scope checks.

    Supports colon-separated namespaces with wildcard suffixes:
        "docs:*"                matches "docs:contracts/2025-Q4"
        "docs:contracts/*"      matches "docs:contracts/acme"
        "docs:contracts/acme"   matches "docs:contracts/acme" (exact)
        "email:internal"        matches "email:internal" (exact)
        "*"                     matches everything

    This is used by Scope.contains_resource() to allow hierarchical
    resource definitions without requiring explicit enumeration of
    every concrete resource identifier.

    NOT the same as glob_match() which is used only for intent binding.
    """
    if pattern == resource:
        return True
    if pattern == "*":
        return True
    if pattern.endswith(":*"):
        prefix = pattern[:-1]  # "docs:" from "docs:*"
        return resource.startswith(prefix)
    if pattern.endswith("/*"):
        prefix = pattern[:-1]  # "docs:contracts/" from "docs:contracts/*"
        return resource.startswith(prefix)
    return False


# ---------------------------------------------------------------------------
# Definition 4.1 — Authorization Scope
# ---------------------------------------------------------------------------

CompositionPair = tuple[str, str]
CompositionSequence = tuple[str, ...]  # k-tuple: ordered sequence of k action classes


@dataclass(frozen=True)
class Scope:
    """Authorization scope S = (R, A, D, X).

    Components are finite sets of identifiers. A resource may end in "*", which
    covers everything under that prefix; other globs are expanded before the
    scope is sealed into the Authorization Envelope.

    Forms a bounded meet-semilattice under component-wise ordering.
    """

    resources: frozenset[str]
    actions: frozenset[str]
    data_classifications: frozenset[str]
    composition_restrictions: frozenset[CompositionPair] = field(default_factory=frozenset)

    def meet(self, other: Scope) -> Scope:
        """Narrowing operation S₁ ⊓ S₂.

        Resources, actions, data_classifications: intersection.
        Composition restrictions: union (asymmetric — restrictions only grow).
        """
        return Scope(
            resources=self.resources & other.resources,
            actions=self.actions & other.actions,
            data_classifications=self.data_classifications & other.data_classifications,
            composition_restrictions=self.composition_restrictions | other.composition_restrictions,
        )

    def contains_resource(self, resource: str) -> bool:
        """Check if a resource is covered by this scope's resource set.

        Supports hierarchical matching: "docs:*" covers "docs:contracts/acme".
        Falls back to exact membership for non-wildcard entries.
        """
        return any(resource_matches(pattern, resource) for pattern in self.resources)

    def contains_action(self, action: str) -> bool:
        """Check if an action is in this scope's action set (exact match)."""
        return action in self.actions

    def contains_data_classification(self, classification: str) -> bool:
        """Check if a data classification is in this scope (exact match)."""
        return classification in self.data_classifications

    def is_subset_of(self, other: Scope) -> bool:
        """S₁ ⊑ S₂ — lattice ordering check."""
        return (
            self.resources <= other.resources
            and self.actions <= other.actions
            and self.data_classifications <= other.data_classifications
            and self.composition_restrictions >= other.composition_restrictions
        )

    @staticmethod
    def top(resources: frozenset[str], actions: frozenset[str],
            data_classifications: frozenset[str]) -> Scope:
        """Top element of the lattice (widest scope, no restrictions)."""
        return Scope(resources, actions, data_classifications, frozenset())

    @staticmethod
    def bottom() -> Scope:
        """Bottom element — no authority.

        Note: composition_restrictions is empty because with no actions
        and no resources, restrictions are vacuously satisfied.
        For the lattice ordering check (is_subset_of), bottom ⊑ S holds
        for any S that also has empty composition_restrictions.
        """
        return Scope(frozenset(), frozenset(), frozenset(), frozenset())


# ---------------------------------------------------------------------------
# Definition 4.2 — Principal Chain (entity; chain structure in Envelope below)
# ---------------------------------------------------------------------------

class ExecutionRole(Enum):
    AS_USER = "as_user"
    ON_BEHALF_OF = "on_behalf_of"
    AS_AGENT = "as_agent"
    AS_SYSTEM = "as_system"


@dataclass(frozen=True)
class Principal:
    """An entity that can hold scope and be held accountable."""

    principal_id: str
    role: ExecutionRole
    role_scope: Scope

    @property
    def is_human(self) -> bool:
        return self.role == ExecutionRole.AS_USER


# ---------------------------------------------------------------------------
# Definition 4.3 — Delegation Budget (structure only; tracking in apc.budget)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DelegationBudgetSpec:
    """Immutable budget specification attached at session init."""

    max_delegation_depth: int
    max_blast_radius: float          # normalized 0..1
    max_irreversible_effects: int
    max_sensitivity_class: str       # e.g. "confidential"
    cross_domain_composition: bool
    max_cost: float

    def is_within(self, parent: DelegationBudgetSpec) -> bool:
        """True if every ceiling is at most the parent's (Definition 4.3)."""
        return (
            self.max_delegation_depth <= parent.max_delegation_depth
            and self.max_blast_radius <= parent.max_blast_radius + 1e-9
            and self.max_irreversible_effects <= parent.max_irreversible_effects
            and SENSITIVITY_ORDER.get(self.max_sensitivity_class, len(SENSITIVITY_ORDER))
            <= SENSITIVITY_ORDER.get(parent.max_sensitivity_class, -1)
            and (parent.cross_domain_composition or not self.cross_domain_composition)
            and self.max_cost <= parent.max_cost + 1e-9
        )

    def meet(self, other: DelegationBudgetSpec) -> DelegationBudgetSpec:
        """Component-wise tightest ceilings of two specs."""
        self_sens = SENSITIVITY_ORDER.get(self.max_sensitivity_class, 0)
        other_sens = SENSITIVITY_ORDER.get(other.max_sensitivity_class, 0)
        return DelegationBudgetSpec(
            max_delegation_depth=min(self.max_delegation_depth, other.max_delegation_depth),
            max_blast_radius=min(self.max_blast_radius, other.max_blast_radius),
            max_irreversible_effects=min(
                self.max_irreversible_effects, other.max_irreversible_effects,
            ),
            max_sensitivity_class=(
                self.max_sensitivity_class if self_sens <= other_sens
                else other.max_sensitivity_class
            ),
            cross_domain_composition=(
                self.cross_domain_composition and other.cross_domain_composition
            ),
            max_cost=min(self.max_cost, other.max_cost),
        )

    def attenuated(self, factor: float) -> DelegationBudgetSpec:
        """Scale the quantitative ceilings by ``factor`` (Appendix: default 0.7).

        Depth, sensitivity and cross-domain permission are not scaled: they are
        ceilings on position and class, not on a consumable quantity.
        """
        if not 0.0 <= factor <= 1.0:
            raise ValueError(f"attenuation factor must be in [0, 1], got {factor}")
        return DelegationBudgetSpec(
            max_delegation_depth=self.max_delegation_depth,
            max_blast_radius=self.max_blast_radius * factor,
            max_irreversible_effects=int(self.max_irreversible_effects * factor),
            max_sensitivity_class=self.max_sensitivity_class,
            cross_domain_composition=self.cross_domain_composition,
            max_cost=self.max_cost * factor,
        )


# Sensitivity ordering for budget checks
SENSITIVITY_ORDER = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "regulated": 3,
}


# ---------------------------------------------------------------------------
# Definitions 4.2 + 4.4 — Principal Chain + Scoped Principal (Authorization Envelope)
# ---------------------------------------------------------------------------

@dataclass
class AuthorizationEnvelope:
    """Cryptographically-bound session artifact carrying scope + budget.

    Enforces immutability after signing: once sign() is called, any attempt
    to modify fields raises EnvelopeSealedError. This prevents accidental or
    malicious tampering with security-critical fields after the envelope is
    sealed into the principal chain.

    The signing workflow is: create → configure → sign() → use (read-only).
    """

    envelope_id: str
    task_session_id: str
    originating_principal: Principal
    effective_scope: Scope
    budget_spec: DelegationBudgetSpec
    chain: list[Principal] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    policy_version: str = "1.0"
    _signature: str = ""
    _sealed: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        if not self.chain:
            self.chain = [self.originating_principal]
        if self.expires_at == 0.0:
            self.expires_at = self.created_at + 3600  # 1h default

    def __setattr__(self, name: str, value: object) -> None:
        """Enforce immutability after signing.

        Fields prefixed with '_' (internal state) are always writable to
        support the signing workflow itself. All other fields are locked
        once _sealed is True.
        """
        # Allow setting during __init__ (before _sealed exists) and internal fields
        if name.startswith("_") or not getattr(self, "_sealed", False):
            object.__setattr__(self, name, value)
        else:
            raise EnvelopeSealedError(
                f"cannot modify '{name}' after signing — "
                f"envelope is sealed. Create a new envelope instead."
            )

    @property
    def is_sealed(self) -> bool:
        """True if the envelope has been signed and is now immutable."""
        return self._sealed

    # --- Signing (HMAC-SHA256 for reference; production uses asymmetric) ---
    # NOTE: Production implementations should replace this with an abstract
    # signing interface (e.g. a SigningBackend protocol) to support asymmetric
    # keys, HSMs, or cloud KMS services.

    def sign(self, key: bytes) -> None:
        payload = self._signable_payload()
        self._signature = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
        self._sealed = True

    def verify(self, key: bytes) -> bool:
        payload = self._signable_payload()
        expected = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self._signature, expected)

    def _signable_payload(self) -> str:
        """Canonical JSON payload covering all security-critical fields.

        Includes scope, budget, chain, expiration, and policy version so that
        any tampering with these fields invalidates the signature.
        """
        return json.dumps({
            "envelope_id": self.envelope_id,
            "task_session_id": self.task_session_id,
            "originating_principal": self.originating_principal.principal_id,
            "chain": [p.principal_id for p in self.chain],
            "scope_resources": sorted(self.effective_scope.resources),
            "scope_actions": sorted(self.effective_scope.actions),
            "scope_data": sorted(self.effective_scope.data_classifications),
            "scope_restrictions": sorted(
                (a, b) for a, b in self.effective_scope.composition_restrictions
            ),
            "budget_max_delegation_depth": self.budget_spec.max_delegation_depth,
            "budget_max_blast_radius": self.budget_spec.max_blast_radius,
            "budget_max_irreversible_effects": self.budget_spec.max_irreversible_effects,
            "budget_max_sensitivity_class": self.budget_spec.max_sensitivity_class,
            "budget_cross_domain_composition": self.budget_spec.cross_domain_composition,
            "budget_max_cost": self.budget_spec.max_cost,
            "expires_at": self.expires_at,
            "policy_version": self.policy_version,
        }, sort_keys=True)

    @property
    def is_expired(self) -> bool:
        return time.time() > self.expires_at

    # --- Narrowing (Definition 4.4) ---

    def narrow(
        self,
        delegate: Principal,
        key: bytes,
        budget_spec: DelegationBudgetSpec | None = None,
        attenuation: float | None = None,
    ) -> AuthorizationEnvelope:
        """Create a narrowed envelope for a downstream principal.

        S(pᵢ) = S(pᵢ₋₁) ⊓ S_role(pᵢ), and B(pᵢ) ≤ B(pᵢ₋₁) component-wise.

        The child's budget ceilings are ``budget_spec`` if given (it must lie
        within the parent's), otherwise the parent's scaled by ``attenuation``
        if given, otherwise the parent's unchanged. A child can never receive
        a wider budget than its parent.

        The child may exceed the delegation-depth ceiling; such an envelope is
        minted but every action under it is denied by Condition 2c.
        """
        if budget_spec is not None and attenuation is not None:
            raise ValueError("pass budget_spec or attenuation, not both")
        if budget_spec is not None:
            if not budget_spec.is_within(self.budget_spec):
                raise ValueError("delegated budget must not exceed the parent's budget")
            child_budget = budget_spec
        elif attenuation is not None:
            child_budget = self.budget_spec.attenuated(attenuation)
        else:
            child_budget = self.budget_spec

        if any(p.principal_id == delegate.principal_id for p in self.chain):
            # Every principal of a chain is a distinct identity (Definition
            # "principal chain"): an approval is bound to a chain prefix, and a
            # repeated identity would let a deeper occurrence present it.
            raise ValueError(
                f"principal {delegate.principal_id} is already in the chain")
        narrowed_scope = self.effective_scope.meet(delegate.role_scope)
        new_chain = list(self.chain) + [delegate]

        child = AuthorizationEnvelope(
            envelope_id=f"{self.envelope_id}:{len(new_chain) - 1}",
            task_session_id=self.task_session_id,
            originating_principal=self.originating_principal,
            effective_scope=narrowed_scope,
            budget_spec=child_budget,
            chain=new_chain,
            created_at=time.time(),
            expires_at=self.expires_at,  # inherit parent expiry
            policy_version=self.policy_version,
        )
        child.sign(key)
        return child

    @property
    def delegation_depth(self) -> int:
        return len(self.chain) - 1


# ---------------------------------------------------------------------------
# Definition 4.5 — Blast Radius + Proposition 4.7
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ResourceBlastProfile:
    """Maps resources to their blast-radius contribution blast(r) ∈ [0,1].

    Paper Definition 4.5: blast(r) is the normalized blast-radius contribution
    of resource r, assigned by infrastructure at deployment time. Used to
    compute BR_max and, when given to the PDP, to charge Condition 2c.

    Keys may be exact identifiers or hierarchical patterns ("docs:*"); the
    exact key wins, then the longest matching pattern. A resource that matches
    no key gets ``default``, which is 1.0 (the most a resource can contribute)
    so that an unprofiled resource is never cheaper than a profiled one.
    """

    _weights: tuple[tuple[str, float], ...] = ()
    default: float = 1.0

    def blast(self, resource: str) -> float:
        """Return blast(r): exact key, else longest matching pattern, else default."""
        weights = dict(self._weights)
        if resource in weights:
            return weights[resource]
        matching = [p for p in weights if resource_matches(p, resource)]
        if matching:
            return weights[max(matching, key=len)]
        return self.default

    @staticmethod
    def from_dict(weights: dict[str, float], default: float = 1.0) -> ResourceBlastProfile:
        return ResourceBlastProfile(_weights=tuple(weights.items()), default=default)


def blast_radius_max(
    envelope: AuthorizationEnvelope,
    resource_profile: ResourceBlastProfile | None = None,
    budget_remaining: float | None = None,
) -> frozenset[str]:
    """Upper bound on reachable resources for the current chain tip.

    Paper Definition 4.5:
        BR_max(p_i) = R(S(p_i)) ∩ {r : blast(r) ≤ β_max − β_consumed}

    When resource_profile and budget_remaining are provided, computes the
    full intersection. Otherwise returns R(S(p_i)) as a conservative upper
    bound (every scope resource is considered reachable).
    """
    scope_resources = envelope.effective_scope.resources
    if resource_profile is None or budget_remaining is None:
        return scope_resources
    return frozenset(
        r for r in scope_resources
        if resource_profile.blast(r) <= budget_remaining + 1e-9
    )


def verify_blast_radius_monotonicity(
    parent: AuthorizationEnvelope,
    child: AuthorizationEnvelope,
    resource_profile: ResourceBlastProfile | None = None,
    parent_budget_remaining: float | None = None,
    child_budget_remaining: float | None = None,
) -> bool:
    """Proposition 4.7: BR_max(pᵢ) ⊆ BR_max(pᵢ₋₁)."""
    br_parent = blast_radius_max(parent, resource_profile, parent_budget_remaining)
    br_child = blast_radius_max(child, resource_profile, child_budget_remaining)
    return br_child <= br_parent


# ---------------------------------------------------------------------------
# Glob matching — infrastructure utility for intent binding (Condition 6)
# ---------------------------------------------------------------------------

def glob_match(pattern: str, value: str) -> bool:
    """Simple glob matching: * matches any sequence of characters.

    Used by intent binding (Condition 6) for pattern-based resource and
    action matching. NOT used by scope algebra (Definition 4.1), which
    operates on finite sets of concrete identifiers.

    Examples:
        docs:contracts/* matches docs:contracts/2025-Q4
        docs:* matches docs:anything
        * matches everything
    """
    regex = re.escape(pattern).replace(r"\*", ".*")
    return re.fullmatch(regex, value) is not None
