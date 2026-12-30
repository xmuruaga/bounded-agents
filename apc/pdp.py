"""
apc.pdp — Policy Decision Point.

Implements the six-condition action-admissibility predicate (Section 5.3)
and the validation rules of Appendix D, plus two operational rules enforced
before evaluation: envelope revocation and per-principal rate limiting, which
deny without committing evidence.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from apc.approval import ApprovalStore, compute_action_hash
from apc.budget import ActionCost, BudgetState
from apc.calibrate import ActionProfile, ImpactWeights
from apc.compose import CompositionChecker, StalePositionError
from apc.core import AuthorizationEnvelope, ResourceBlastProfile
from apc.intent import IntentChecker
from apc.logging import apc_logger
from apc.parameters import ParameterValidator


# ---------------------------------------------------------------------------
# Proposed Action
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProposedAction:
    """A concrete action submitted for admissibility evaluation."""

    action_type: str
    target_resource: str
    parameters: dict[str, Any]
    actor_principal_id: str
    task_session_id: str
    policy_version: str
    # Cost descriptors for budget
    blast_radius: float = 0.0
    irreversible_effects: int = 0
    sensitivity_class: str = "public"
    is_cross_domain: bool = False
    compute_cost: float = 0.0
    # Impact profile for approval check
    irreversibility_score: float = 0.0
    blast_radius_score: float = 0.0
    sensitivity_score: float = 0.0
    # True when the effect may happen after the call returns (a queued send,
    # a scheduled job). The act then stays open until its outcome is
    # reported, and ordered composition holds back acts it could reorder.
    deferred_effect: bool = False
    # True when the action spends a metered amount the PDP cannot see (an
    # allocation sized later). An unseen amount is never taken as zero: the
    # action needs an approval, and is denied once the cost ceiling is spent.
    cost_unknown: bool = False


def actor_chain(envelope: AuthorizationEnvelope, actor_principal_id: str) -> tuple[str, ...]:
    """Principals from the human originator to the acting principal.

    Approval tokens are bound to this chain (Condition 4), so an approval a
    delegator obtained cannot be used by its delegate. Returns the whole
    chain if the actor is not in it (Condition 1 then denies the action).
    """
    ids = [p.principal_id for p in envelope.chain]
    if actor_principal_id in ids:
        return tuple(ids[: ids.index(actor_principal_id) + 1])
    return tuple(ids)


# ---------------------------------------------------------------------------
# Evidence Sink (with integrity verification)
# ---------------------------------------------------------------------------

class EvidenceSinkBackend(Protocol):
    """Protocol for pluggable evidence storage backends.

    Production implementations should connect to append-only stores
    (e.g. object storage with a retention lock, or a transparency log).
    """

    def store(self, package: dict[str, Any]) -> bool:
        """Persist an evidence package. Returns True on success."""
        ...

    def verify_integrity(self) -> bool:
        """Verify the integrity of the evidence chain."""
        ...


class EvidenceSink:
    """Infrastructure-side evidence commitment with integrity chain.

    Each evidence package includes a hash of the previous package,
    forming a tamper-evident chain. Any deletion or modification of
    an intermediate entry breaks the chain and is detectable via
    verify_integrity().

    Production implementations should use the EvidenceSinkBackend
    protocol to connect to append-only stores.
    """

    def __init__(self, backend: EvidenceSinkBackend | None = None) -> None:
        self._available = True
        self._packages: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._backend = backend
        self._chain_head: str = "genesis"  # hash of the previous package

    @property
    def is_available(self) -> bool:
        return self._available

    def set_available(self, available: bool) -> None:
        self._available = available

    def commit(self, package: dict[str, Any]) -> bool:
        if not self._available:
            return False
        with self._lock:
            # Build integrity chain
            package_with_chain = {
                **package,
                "committed_at": time.time(),
                "sequence_number": len(self._packages),
                "previous_hash": self._chain_head,
            }
            # Compute hash of this package for the chain
            content_hash = self._hash_package(package_with_chain)
            package_with_chain["content_hash"] = content_hash

            # Persist to backend if available
            if self._backend is not None:
                if not self._backend.store(package_with_chain):
                    return False

            self._packages.append(package_with_chain)
            self._chain_head = content_hash
            return True

    def verify_integrity(self) -> EvidenceIntegrityResult:
        """Verify the integrity of the entire evidence chain.

        Checks that each package's previous_hash matches the content_hash
        of the preceding package, and that no packages have been modified.
        """
        with self._lock:
            if not self._packages:
                return EvidenceIntegrityResult(valid=True, total_packages=0)

            expected_prev = "genesis"
            for i, pkg in enumerate(self._packages):
                # Check chain linkage
                if pkg.get("previous_hash") != expected_prev:
                    return EvidenceIntegrityResult(
                        valid=False,
                        total_packages=len(self._packages),
                        broken_at_index=i,
                        detail=f"chain break at index {i}: expected previous_hash "
                               f"'{expected_prev}', got '{pkg.get('previous_hash')}'",
                    )
                # Verify content hash
                stored_hash = pkg.get("content_hash", "")
                recomputed = self._hash_package(
                    {k: v for k, v in pkg.items() if k != "content_hash"}
                )
                if stored_hash != recomputed:
                    return EvidenceIntegrityResult(
                        valid=False,
                        total_packages=len(self._packages),
                        broken_at_index=i,
                        detail=f"content tampered at index {i}",
                    )
                expected_prev = stored_hash

            return EvidenceIntegrityResult(
                valid=True,
                total_packages=len(self._packages),
            )

    @property
    def packages(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._packages)

    @staticmethod
    def _hash_package(package: dict[str, Any]) -> str:
        """Deterministic hash of an evidence package."""
        canonical = json.dumps(package, sort_keys=True, default=str)
        return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class EvidenceIntegrityResult:
    """Result of evidence chain integrity verification."""
    valid: bool
    total_packages: int = 0
    broken_at_index: int = -1
    detail: str = ""


# ---------------------------------------------------------------------------
# Envelope Revocation Registry
# ---------------------------------------------------------------------------

class RevocationRegistry:
    """Registry of revoked envelope IDs.

    When an envelope is compromised, its ID is added to this registry.
    The PDP checks this registry before evaluating any action. This
    provides immediate invalidation without waiting for expiration.

    Production implementations should back this with a distributed
    cache (e.g. Redis) or database for cross-node consistency.
    """

    def __init__(self) -> None:
        self._revoked: dict[str, float] = {}  # envelope_id -> revocation timestamp
        self._lock = threading.Lock()

    def revoke(self, envelope_id: str, reason: str = "") -> None:
        """Revoke an envelope by ID. Takes effect immediately."""
        with self._lock:
            self._revoked[envelope_id] = time.time()

    def is_revoked(self, envelope_id: str) -> bool:
        """Check if an envelope has been revoked."""
        with self._lock:
            return envelope_id in self._revoked

    @property
    def revoked_count(self) -> int:
        with self._lock:
            return len(self._revoked)


# ---------------------------------------------------------------------------
# Rate Limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    """Sliding-window rate limiter for PDP evaluations.

    Prevents brute-force probing of the admissibility predicate by
    limiting the number of evaluations per principal per time window.

    Uses a per-principal sliding window: each evaluation is timestamped,
    and evaluations older than the window are pruned on each check.
    """

    def __init__(
        self,
        max_evaluations: int = 100,
        window_seconds: float = 60.0,
    ) -> None:
        self._max_evaluations = max_evaluations
        self._window_seconds = window_seconds
        self._timestamps: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check_and_record(self, principal_id: str) -> RateLimitResult:
        """Check if the principal is within rate limits, and record the attempt.

        Returns a result indicating whether the evaluation is allowed.
        """
        now = time.time()
        cutoff = now - self._window_seconds

        with self._lock:
            timestamps = self._timestamps.get(principal_id, [])
            # Prune old entries
            timestamps = [t for t in timestamps if t > cutoff]

            if len(timestamps) >= self._max_evaluations:
                self._timestamps[principal_id] = timestamps
                return RateLimitResult(
                    allowed=False,
                    current_count=len(timestamps),
                    max_allowed=self._max_evaluations,
                    window_seconds=self._window_seconds,
                    retry_after=timestamps[0] + self._window_seconds - now,
                )

            timestamps.append(now)
            self._timestamps[principal_id] = timestamps
            return RateLimitResult(
                allowed=True,
                current_count=len(timestamps),
                max_allowed=self._max_evaluations,
                window_seconds=self._window_seconds,
            )


@dataclass(frozen=True)
class RateLimitResult:
    """Result of a rate limit check."""
    allowed: bool
    current_count: int = 0
    max_allowed: int = 0
    window_seconds: float = 0.0
    retry_after: float = 0.0


# ---------------------------------------------------------------------------
# Admissibility Decision
# ---------------------------------------------------------------------------

@dataclass
class AdmissibilityDecision:
    admitted: bool
    condition_results: dict[str, ConditionResult] = field(default_factory=dict)
    denial_reasons: list[str] = field(default_factory=list)
    # Admission number in the session history, when admitted.
    act_seq: int | None = None
    # When denied for want of an approval (C4, or a requestable completion):
    # the position the act would have taken. An approval is bound to it.
    approval_position: int | None = None

    @property
    def summary(self) -> str:
        if self.admitted:
            return "ADMITTED"
        return f"DENIED: {'; '.join(self.denial_reasons)}"


@dataclass(frozen=True)
class ConditionResult:
    name: str
    passed: bool
    detail: str = ""


# ---------------------------------------------------------------------------
# Policy Decision Point
# ---------------------------------------------------------------------------

class PolicyDecisionPoint:
    """Evaluates the six-condition admissibility predicate.

    Rule 1: Fail closed — missing data → deny.
    Rule 2: Conjunctive — all six must pass.
    Rule 3: Envelope takes precedence over manifest.
    Rule 4: Temporal validity — expired → deny.
    Rule 5: Action-hash integrity for approval tokens.
    Rule 6: Budget precedence — exhausted → deny.
    Rule 7: Evidence availability — unreachable → deny.
    Rule 8: Composition check against full session history.
    Rule 9: Intent conformance — graduated enforcement.
    Rule 10: Envelope revocation — revoked → deny.
    Rule 11: Rate limiting — exceeded → deny.
    """

    def __init__(
        self,
        signing_key: bytes,
        impact_weights: ImpactWeights,
        approval_threshold: float,
        approval_store: ApprovalStore,
        evidence_sink: EvidenceSink,
        revocation_registry: RevocationRegistry | None = None,
        rate_limiter: RateLimiter | None = None,
        parameter_validator: ParameterValidator | None = None,
        resource_profile: ResourceBlastProfile | None = None,
        open_until_reported: bool = False,
    ) -> None:
        self._signing_key = signing_key
        self._impact_weights = impact_weights
        self._approval_threshold = approval_threshold
        self._approval_store = approval_store
        self._evidence_sink = evidence_sink
        self._revocation_registry = revocation_registry
        self._rate_limiter = rate_limiter
        self._parameter_validator = parameter_validator
        # Infrastructure-assigned blast(r) (Definition 4.5). When set, an
        # action is charged at least blast(target) in Condition 2c, whatever
        # its own descriptor says.
        self._resource_profile = resource_profile
        # Admit every act open, to be closed by the PEP when its call returns.
        # Needed when a session's calls can run concurrently: a synchronous call
        # recorded completed at admission may still be running when a racing
        # act is admitted. With calls run one at a time it can stay off.
        self._open_until_reported = open_until_reported
        self._lock = threading.Lock()

    def evaluate(
        self,
        action: ProposedAction,
        envelope: AuthorizationEnvelope,
        budget: BudgetState,
        composition_checker: CompositionChecker,
        approval_token_id: str | None = None,
        intent_checker: IntentChecker | None = None,
    ) -> AdmissibilityDecision:
        conditions: dict[str, ConditionResult] = {}
        denials: list[str] = []

        # --- Rule 1: Fail closed on missing data ---
        if envelope is None or budget is None or composition_checker is None:
            return AdmissibilityDecision(
                admitted=False,
                denial_reasons=["fail_closed: missing evaluation data"],
            )

        # --- Rule 11: Rate limiting ---
        if self._rate_limiter is not None:
            rate_result = self._rate_limiter.check_and_record(action.actor_principal_id)
            if not rate_result.allowed:
                return AdmissibilityDecision(
                    admitted=False,
                    denial_reasons=[
                        f"rate_limit_exceeded: {rate_result.current_count}/"
                        f"{rate_result.max_allowed} evaluations in "
                        f"{rate_result.window_seconds}s window"
                    ],
                )

        # --- Rule 10: Envelope revocation ---
        if self._revocation_registry is not None:
            if self._revocation_registry.is_revoked(envelope.envelope_id):
                return AdmissibilityDecision(
                    admitted=False,
                    denial_reasons=[f"envelope '{envelope.envelope_id}' has been revoked"],
                )

        # --- Rule 4: Temporal validity ---
        if envelope.is_expired:
            return AdmissibilityDecision(
                admitted=False,
                denial_reasons=["envelope expired"],
            )

        # Lock order: PDP, session history, then budget. Settlement takes the
        # same budget lock, even when it comes through another PDP.
        with self._lock, composition_checker.session_lock, budget.transaction_lock:
            # --- Rule 6: Budget exhaustion ---
            if budget.is_exhausted:
                return AdmissibilityDecision(
                    admitted=False, denial_reasons=["budget exhausted"],
                )

            # --- Rule 7: Evidence availability ---
            if not self._evidence_sink.is_available:
                return AdmissibilityDecision(
                    admitted=False, denial_reasons=["evidence sink unavailable"],
                )

            return self._evaluate_conditions(
                action, envelope, budget, composition_checker,
                approval_token_id, intent_checker,
                conditions, denials,
            )

    def _evaluate_conditions(
        self,
        action: ProposedAction,
        envelope: AuthorizationEnvelope,
        budget: BudgetState,
        composition_checker: CompositionChecker,
        approval_token_id: str | None,
        intent_checker: IntentChecker | None,
        conditions: dict[str, ConditionResult],
        denials: list[str],
    ) -> AdmissibilityDecision:
        """Evaluate all six conditions under the PDP lock."""
        # The history position this decision is taken on. An approval is bound
        # to it, and the admission is recorded at it or refused (a second PDP
        # sharing the checker cannot interleave a decision and its record).
        position = composition_checker.admission_count
        token_valid = (approval_token_id is not None
                       and self._validate_token(action, envelope, approval_token_id,
                                                position) is None)

        # --- Condition 1: Identity Binding ---
        c1 = self._check_identity(action, envelope)
        conditions["identity_binding"] = c1
        if not c1.passed:
            denials.append(c1.detail)

        # --- Condition 2: Scope Attenuation + Composition Closure ---
        c2a = self._check_scope(action, envelope)
        conditions["scope_attenuation"] = c2a
        if not c2a.passed:
            denials.append(c2a.detail)

        # Rule 8: Composition check against full session history
        c2b = self._check_composition(action, envelope, composition_checker,
                                      approval_token_id if token_valid else None)
        conditions["composition_closure"] = c2b
        if not c2b.passed:
            denials.append(c2b.detail)

        # Budget check
        c2c = self._check_budget(action, envelope, budget)
        conditions["budget"] = c2c
        if not c2c.passed:
            denials.append(c2c.detail)

        # --- Condition 3: Context and State Binding ---
        c3 = self._check_context(action, envelope)
        conditions["context_binding"] = c3
        if not c3.passed:
            denials.append(c3.detail)

        # --- Condition 4: Approval Binding ---
        c4 = self._check_approval(
            action, envelope, approval_token_id, position,
            budget,
        )
        conditions["approval_binding"] = c4
        if not c4.passed:
            denials.append(c4.detail)

        # --- Condition 5: Evidence Commitment ---
        # Note: Evidence availability is already checked by Rule 7 (early return).
        # This condition records the passing result for the decision audit trail.
        conditions["evidence_commitment"] = ConditionResult("evidence_commitment", True)

        # --- Condition 6: Intent Binding (Rule 9) ---
        c6 = self._check_intent(action, intent_checker)
        conditions["intent_binding"] = c6
        if not c6.passed:
            denials.append(c6.detail)

        # --- Parameter Validation (optional, addresses parameter-level exfiltration) ---
        c_param = self._check_parameters(action)
        if c_param is not None:
            conditions["parameter_validation"] = c_param
            if not c_param.passed:
                denials.append(c_param.detail)

        # --- Rule 2: Conjunctive evaluation ---
        admitted = len(denials) == 0

        decision = AdmissibilityDecision(
            admitted=admitted,
            condition_results=conditions,
            denial_reasons=denials,
        )

        # If admitted, commit evidence, record composition, consume budget.
        # Section 5.3, C5: if the commit fails, the action is denied. Nothing
        # is recorded in the history or charged to the budget until the
        # evidence is committed.
        if admitted and composition_checker.admission_count != position:
            # Another PDP sharing this session's checker has advanced the
            # history since this decision read it: refuse before any admission
            # evidence is written, so the evidence chain records only the
            # denial. (The record below still refuses a taken position, for a
            # decision that loses the race after this check.)
            reason = (f"stale view: decision taken at position {position}, "
                      f"history is at {composition_checker.admission_count}")
            self._commit_evidence(action, envelope, budget, admitted=False,
                                  denial_reasons=[reason])
            return AdmissibilityDecision(
                admitted=False, condition_results=conditions, denial_reasons=[reason],
            )
        if admitted:
            commit_ok = self._commit_evidence(action, envelope, budget, admitted=True)
            if not commit_ok:
                apc_logger.evidence_failure(
                    envelope.task_session_id,
                    "commit failed post-admission",
                    action_type=action.action_type,
                )
                return AdmissibilityDecision(
                    admitted=False,
                    condition_results=conditions,
                    denial_reasons=["evidence commit failed post-admission"],
                )
            try:
                decision.act_seq = composition_checker.record(
                    action.action_type, resource=action.target_resource,
                    open=action.deferred_effect or self._open_until_reported,
                    at=position,
                )
            except StalePositionError as exc:
                # Decided on a view another PDP has since advanced: the act is
                # not admitted, and the caller re-evaluates on the new view.
                reason = f"stale view: {exc}"
                self._commit_evidence(action, envelope, budget, admitted=False,
                                      denial_reasons=[reason])
                return AdmissibilityDecision(
                    admitted=False, condition_results=conditions, denial_reasons=[reason],
                )
            # The budget lock has covered C2c through this charge.
            charged = budget.consume(self._cost(action), ceiling=envelope.budget_spec)
            if not charged.allowed:
                raise RuntimeError(
                    f"budget charged outside admission: {charged.violations}")
            if action.cost_unknown:
                budget.mark_unsettled()
            # Consume the approval token only if this admission used it
            if approval_token_id and token_valid:
                self._approval_store.consume(approval_token_id)

            apc_logger.admission(
                action.action_type, action.target_resource,
                action.actor_principal_id, envelope.task_session_id,
            )
        else:
            failed = {k for k, v in conditions.items() if not v.passed}
            requestable = failed == {"approval_binding"} or (
                "composition_closure" in failed
                and failed <= {"composition_closure", "approval_binding"}
                and composition_checker.check(
                    action.action_type, resource=action.target_resource).requestable
            )
            if requestable:
                decision.approval_position = position
            # Denied actions also produce evidence for audit completeness.
            self._commit_evidence(action, envelope, budget, admitted=False,
                                  denial_reasons=denials)
            apc_logger.denial(
                action.action_type, action.target_resource,
                action.actor_principal_id, envelope.task_session_id,
                reasons=denials,
            )

        return decision

    def report_outcome(
        self,
        composition_checker: CompositionChecker,
        envelope: AuthorizationEnvelope,
        act_seq: int,
        *,
        failed: bool = False,
    ) -> None:
        """Record the outcome of an open act (one admitted with deferred_effect).

        Only the PEP that admitted the act should report it, and only once.
        A failed act had no effect: it keeps its position but fills no step.
        A completed act stops holding back other acts.
        If evidence cannot be saved the act stays open for a retry.
        """
        with self._lock, composition_checker.session_lock:
            if composition_checker.outcome(act_seq) != "open":
                raise ValueError(f"act {act_seq} is not open")
            if not self._evidence_sink.commit({
                "event": "outcome",
                "act_seq": act_seq,
                "outcome": "failed" if failed else "completed",
                "envelope_id": envelope.envelope_id,
                "task_session_id": envelope.task_session_id,
            }):
                raise RuntimeError(f"outcome of act {act_seq} not recorded: evidence unavailable")
            composition_checker.report_outcome(act_seq, failed=failed)

    def settle_cost(
        self, budget: BudgetState, envelope: AuthorizationEnvelope, amount: float,
    ) -> None:
        """Book the reported cost of an act that was admitted with an unseen cost.

        Until it is booked, later actions that spend the cost budget need an
        approval (an unseen amount is never taken as zero). A failed evidence
        write leaves the cost unsettled so that the report can be retried.
        """
        with self._lock:
            budget.settle_cost(amount, confirm=lambda: self._evidence_sink.commit({
                "event": "cost_settled",
                "amount": amount,
                "envelope_id": envelope.envelope_id,
                "task_session_id": envelope.task_session_id,
            }))

    # --- Individual condition checks ---

    def _check_identity(
        self, action: ProposedAction, envelope: AuthorizationEnvelope
    ) -> ConditionResult:
        # Actor must be in the chain
        chain_ids = {p.principal_id for p in envelope.chain}
        if action.actor_principal_id not in chain_ids:
            return ConditionResult(
                "identity_binding", False,
                f"actor {action.actor_principal_id} not in principal chain",
            )
        # Envelope signature must verify
        if not envelope.verify(self._signing_key):
            return ConditionResult(
                "identity_binding", False, "envelope signature invalid",
            )
        return ConditionResult("identity_binding", True)

    def _check_scope(
        self, action: ProposedAction, envelope: AuthorizationEnvelope
    ) -> ConditionResult:
        scope = envelope.effective_scope
        # Rule 3: Envelope is authoritative.
        # Scope resources support hierarchical matching via contains_resource():
        # "docs:*" covers "docs:contracts/acme". For backward compatibility,
        # exact membership is checked first, then hierarchical patterns.
        if not scope.contains_resource(action.target_resource):
            return ConditionResult(
                "scope_attenuation", False,
                f"resource {action.target_resource} not in scope",
            )
        if not scope.contains_action(action.action_type):
            return ConditionResult(
                "scope_attenuation", False,
                f"action {action.action_type} not in scope",
            )
        if not scope.contains_data_classification(action.sensitivity_class):
            return ConditionResult(
                "scope_attenuation", False,
                f"data classification {action.sensitivity_class} not in scope",
            )
        return ConditionResult("scope_attenuation", True)

    def _check_composition(
        self,
        action: ProposedAction,
        envelope: AuthorizationEnvelope,
        checker: CompositionChecker,
        token_id: str | None = None,
    ) -> ConditionResult:
        if not checker.holds_pairs(envelope.effective_scope.composition_restrictions):
            # The composition set is one per session, the same for every
            # principal; an envelope whose pairs the session does not check
            # belongs to a session this checker was not built for.
            return ConditionResult(
                "composition_closure", False,
                "session composition set does not hold this principal's pairs",
            )
        result = checker.check(action.action_type, resource=action.target_resource)
        if not result.allowed and result.requestable and token_id is not None:
            # A requestable denial is lifted only by an approval of this act, for
            # this actor chain at this position, naming every completed sequence.
            error = self._validate_token(action, envelope, token_id, checker.admission_count)
            token = self._approval_store.get(token_id)
            if error is None and token is not None and set(result.k_tuple_violation_ids) <= set(
                token.approves_restrictions
            ):
                return ConditionResult(
                    "composition_closure", True,
                    f"approved completion of {result.k_tuple_violations}",
                )
        if not result.allowed:
            details = []
            if result.violations:
                details.append(f"pair violations: {result.violations}")
            if result.k_tuple_violations:
                details.append(f"k-tuple violations: {result.k_tuple_violations}")
            if result.pending:
                details.append(
                    f"history_pending: an open act may still take effect "
                    f"for {result.pending}; retry once its outcome is reported"
                )
            return ConditionResult(
                "composition_closure", False,
                f"composition violation: {'; '.join(details)}",
            )
        return ConditionResult("composition_closure", True)

    def _cost(self, action: ProposedAction) -> ActionCost:
        blast = action.blast_radius
        if self._resource_profile is not None:
            blast = max(blast, self._resource_profile.blast(action.target_resource))
        return ActionCost(
            blast_radius=blast,
            irreversible_effects=action.irreversible_effects,
            sensitivity_class=action.sensitivity_class,
            is_cross_domain=action.is_cross_domain,
            compute_cost=action.compute_cost,
        )

    def _check_budget(
        self,
        action: ProposedAction,
        envelope: AuthorizationEnvelope,
        budget: BudgetState,
    ) -> ConditionResult:
        violations: list[str] = []
        # The acting principal's position in the chain must be within the
        # delegation-depth ceiling it was given.
        ceiling = budget.spec.meet(envelope.budget_spec)
        if envelope.delegation_depth > ceiling.max_delegation_depth:
            violations.append(
                f"delegation_depth: {envelope.delegation_depth} > "
                f"{ceiling.max_delegation_depth}"
            )
        result = budget.check(self._cost(action), ceiling=envelope.budget_spec)
        violations.extend(result.violations)
        if action.cost_unknown and budget.cumulative_cost >= ceiling.max_cost - 1e-9:
            violations.append("cost unknown and the cost ceiling is spent")
        if violations:
            return ConditionResult(
                "budget", False,
                f"budget violation: {tuple(violations)}",
            )
        return ConditionResult("budget", True)

    def _check_context(
        self, action: ProposedAction, envelope: AuthorizationEnvelope
    ) -> ConditionResult:
        if action.task_session_id != envelope.task_session_id:
            return ConditionResult(
                "context_binding", False,
                "task_session_id mismatch (anti-replay)",
            )
        if action.policy_version != envelope.policy_version:
            return ConditionResult(
                "context_binding", False,
                f"policy_version mismatch: {action.policy_version} vs {envelope.policy_version}",
            )
        return ConditionResult("context_binding", True)

    def _check_approval(
        self,
        action: ProposedAction,
        envelope: AuthorizationEnvelope,
        token_id: str | None,
        history_position: int,
        budget: BudgetState | None = None,
    ) -> ConditionResult:
        profile = ActionProfile(
            name=action.action_type,
            irreversibility=action.irreversibility_score,
            blast_radius=action.blast_radius_score,
            sensitivity=action.sensitivity_score,
        )
        impact = self._impact_weights.impact(profile)

        # An earlier unseen cost not yet reported means the session's true
        # consumption is unknown, so any further spend needs a person.
        unsettled = (budget is not None and budget.unsettled_costs > 0
                     and (action.compute_cost > 0 or action.cost_unknown))
        if impact <= self._approval_threshold and not action.cost_unknown and not unsettled:
            return ConditionResult("approval_binding", True, "below threshold")

        # High impact, or a cost the PDP cannot see: need an approval token
        if token_id is None:
            if impact > self._approval_threshold:
                reason = f"impact {impact:.3f} > threshold {self._approval_threshold}"
            elif action.cost_unknown:
                reason = "cost unknown: an unseen amount needs an approval"
            else:
                reason = "an earlier unseen cost is not settled: further spend needs an approval"
            return ConditionResult(
                "approval_binding", False, f"{reason}, no approval token",
            )

        error = self._validate_token(action, envelope, token_id, history_position)
        if error is not None:
            return ConditionResult("approval_binding", False, error)
        return ConditionResult("approval_binding", True, "approved")

    def _validate_token(
        self,
        action: ProposedAction,
        envelope: AuthorizationEnvelope,
        token_id: str,
        history_position: int,
    ) -> str | None:
        """None if the token approves this exact act, else why it does not."""
        token = self._approval_store.get(token_id)
        if token is None:
            return "approval token not found"
        # Rule 5: Action-hash integrity
        expected_hash = compute_action_hash(
            action.action_type, action.target_resource, action.parameters,
        )
        validation = token.validate_for_action(
            expected_hash, action.task_session_id,
            actor_chain=actor_chain(envelope, action.actor_principal_id),
            history_position=history_position,
        )
        if not validation.valid:
            return f"approval token invalid: {validation.errors}"
        return None

    def _check_intent(
        self,
        action: ProposedAction,
        intent_checker: IntentChecker | None,
    ) -> ConditionResult:
        if intent_checker is None or not intent_checker.has_intent:
            return ConditionResult("intent_binding", True, "no intent spec (trivially satisfied)")

        result = intent_checker.check(action.action_type, action.target_resource)
        if result.admitted:
            detail = "conforms" if result.conforms else f"deviation (mode={result.enforcement_mode.value}): {result.deviations}"
            return ConditionResult("intent_binding", True, detail)

        return ConditionResult(
            "intent_binding", False,
            f"intent violation: {result.deviations}",
        )

    def _check_parameters(self, action: ProposedAction) -> ConditionResult | None:
        """Validate tool parameters against the parameter policy.

        Returns None if no parameter validator is configured (condition
        is not applicable). Returns a ConditionResult otherwise.
        """
        if self._parameter_validator is None:
            return None

        result = self._parameter_validator.validate(
            action.action_type, action.parameters,
        )
        if result.valid:
            return ConditionResult("parameter_validation", True)

        apc_logger.parameter_violation(
            action.action_type, action.target_resource,
            action.actor_principal_id, action.task_session_id,
            violations=list(result.violations),
        )
        return ConditionResult(
            "parameter_validation", False,
            f"parameter violations: {result.violations}",
        )

    def _commit_evidence(
        self,
        action: ProposedAction,
        envelope: AuthorizationEnvelope,
        budget: BudgetState,
        admitted: bool = True,
        denial_reasons: list[str] | None = None,
    ) -> bool:
        """Commit evidence package. Returns True on success, False on failure."""
        package: dict[str, Any] = {
            "action_type": action.action_type,
            "target_resource": action.target_resource,
            "parameters": action.parameters,
            "actor": action.actor_principal_id,
            "envelope_id": envelope.envelope_id,
            "task_session_id": envelope.task_session_id,
            "chain": [p.principal_id for p in envelope.chain],
            "scope_resources": sorted(envelope.effective_scope.resources),
            "budget_remaining_blast": budget.remaining_blast_radius,
            "budget_remaining_cost": budget.remaining_cost,
            "admitted": admitted,
        }
        if denial_reasons:
            package["denial_reasons"] = denial_reasons
        return self._evidence_sink.commit(package)
