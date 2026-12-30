"""
apc.compose — Composition closure checker.

Implements semantic action classes, restriction templates,
and incremental enforcement.

Supports two levels of composition restrictions:
  - Pairwise (k=2): O(|exercised_classes|) per check. Unordered — any
    co-occurrence of the pair in the session triggers a violation.
  - k-tuple (k≥2): order-preserving subsequence match — the k actions must
    appear in the specified order (not necessarily consecutively). Without
    persistent steps, tracked incrementally: O(|k-tuple restrictions|) per
    check while no act is open or failed; with persistent steps,
    O(k * |history|) per step of the restriction the candidate matches.

Resource-qualified k-tuples additionally constrain which resources
participate in the sequence, enabling fine-grained restrictions like
"read from email:* THEN write to calendar:* THEN send_internal"
without blocking the individual actions in other contexts.

Ordered restrictions are about the order in which effects happen, not the
order in which actions are admitted. Two mechanisms keep the two aligned:

  - Open acts. An act whose effect may land after the call that admitted it
    returns (a queued send, a scheduled job) is recorded open and stays open
    until its outcome is reported. While an act matching a step of an ordered
    restriction is open, no other act matching a step of the same restriction
    is admitted, unless both match exactly one step and it is the same step
    (effect-order invariant). The denial is "pending": the caller may retry
    once the open act's outcome is known.
  - Persistent steps. A step whose effect does not end with the act (a public
    share link, a forwarding rule, a webhook, a grant) is marked persistent:
    it is in effect from its admission onward, so it fills its step at every
    later point, including after acts admitted later.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from apc.core import CompositionPair, CompositionSequence, glob_match


# ---------------------------------------------------------------------------
# Semantic Action Classes
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ActionClassMapping:
    """Maps concrete tool operations to semantic action classes."""

    _mapping: tuple[tuple[str, str], ...] = ()

    def classify(self, action_type: str) -> str:
        """Return the semantic class for a concrete action type.

        Exact match first, then longest-prefix match for determinism.
        """
        mapping = dict(self._mapping)
        if action_type in mapping:
            return mapping[action_type]
        # Sort by key length descending so longest prefix wins
        for pattern, cls in sorted(self._mapping, key=lambda x: len(x[0]), reverse=True):
            if action_type.startswith(pattern):
                return cls
        return action_type  # fallback: action is its own class

    @staticmethod
    def from_dict(mapping: dict[str, str]) -> ActionClassMapping:
        return ActionClassMapping(_mapping=tuple(mapping.items()))


# ---------------------------------------------------------------------------
# Restriction Templates
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RestrictionTemplate:
    """Parameterized composition restriction.

    DENY_COMPOSE(source_class, target_class) generates the pair.
    """

    source_class: str
    target_class: str

    @property
    def pair(self) -> CompositionPair:
        return (self.source_class, self.target_class)

    @staticmethod
    def deny_compose(source: str, target: str) -> RestrictionTemplate:
        return RestrictionTemplate(source_class=source, target_class=target)


def compile_templates(templates: list[RestrictionTemplate]) -> frozenset[CompositionPair]:
    """Compile templates into a concrete restriction set X."""
    return frozenset(t.pair for t in templates)


# ---------------------------------------------------------------------------
# k-tuple Restriction Templates
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class KTupleRestriction:
    """A prohibited ordered sequence of k action classes.

    Unlike pairwise restrictions (which are unordered — any co-occurrence
    triggers), k-tuple restrictions are order-preserving: the actions must
    appear in the specified order as a subsequence of the session history.

    Resource qualifiers optionally constrain which resources participate.
    A None qualifier means "any resource for this step".

    Example:
        KTupleRestriction(
            sequence=("read", "write", "send_internal"),
            resource_qualifiers=(("email:*",), None, None),
        )
    Blocks: read(email:msg-1) → write(file:x) → send_internal(calendar:y)
    Allows: write(file:x) → read(email:msg-1) → send_internal(calendar:y)
            (wrong order — read must come before write)
    """

    sequence: CompositionSequence
    resource_qualifiers: tuple[tuple[str, ...] | None, ...] = ()
    persistent_steps: frozenset[int] = frozenset()
    # A completion of an approvable sequence may be admitted with an approval
    # naming it (a requestable denial); otherwise it is always denied.
    approvable: bool = False

    def __post_init__(self) -> None:
        if len(self.sequence) < 2:
            raise ValueError("k-tuple restriction must have k >= 2")
        if self.resource_qualifiers and len(self.resource_qualifiers) != len(self.sequence):
            raise ValueError(
                f"resource_qualifiers length ({len(self.resource_qualifiers)}) "
                f"must match sequence length ({len(self.sequence)})"
            )
        if any(i < 0 or i >= len(self.sequence) for i in self.persistent_steps):
            raise ValueError("persistent_steps must index steps of the sequence")
        if 0 in self.persistent_steps:
            # No step precedes the first, so marking it persistent changes nothing
            # and would only hide an authoring mistake.
            raise ValueError("the first step of a sequence cannot be persistent")

    @property
    def identity(self) -> tuple:
        """What this restriction is: steps, resource qualifiers and persistent
        marks. Two restrictions may share an action-type sequence and differ in
        the rest; an approval names a restriction by this, never by its
        sequence alone (AuthZEN profile, "a PDP tells them apart by what they
        are")."""
        qualifiers = tuple(None if q is None else tuple(q) for q in self.resource_qualifiers)
        if all(q is None for q in qualifiers):
            # Explicit all-None qualifiers name the same restriction as none.
            qualifiers = ()
        return (tuple(self.sequence), qualifiers, tuple(sorted(self.persistent_steps)))

    def step_matches(self, index: int, action_class: str, resource: str) -> bool:
        """True if an act of this class on this resource can fill step ``index``."""
        if action_class != self.sequence[index]:
            return False
        if self.resource_qualifiers and self.resource_qualifiers[index] is not None:
            return any(glob_match(p, resource) for p in self.resource_qualifiers[index])
        return True

    def matched_steps(self, action_class: str, resource: str) -> frozenset[int]:
        return frozenset(
            i for i in range(len(self.sequence))
            if self.step_matches(i, action_class, resource)
        )

    @property
    def k(self) -> int:
        return len(self.sequence)

    @staticmethod
    def deny_sequence(*action_classes: str) -> KTupleRestriction:
        """Create a k-tuple restriction without resource qualifiers."""
        return KTupleRestriction(sequence=tuple(action_classes))

    @staticmethod
    def deny_qualified_sequence(
        steps: list[tuple[str, tuple[str, ...] | None]],
        persistent_steps: frozenset[int] = frozenset(),
    ) -> KTupleRestriction:
        """Create a resource-qualified k-tuple restriction.

        Args:
            steps: list of (action_class, resource_patterns_or_None) tuples.
            persistent_steps: indices of steps whose effect persists.
        """
        sequence = tuple(s[0] for s in steps)
        qualifiers = tuple(s[1] for s in steps)
        return KTupleRestriction(
            sequence=sequence, resource_qualifiers=qualifiers,
            persistent_steps=persistent_steps,
        )


# ---------------------------------------------------------------------------
# Composition Closure Checker (incremental, pairwise + k-tuple)
# ---------------------------------------------------------------------------

class StalePositionError(ValueError):
    """An admission decided on a stale view of the history names a taken position."""


@dataclass
class _HistoryEntry:
    """An admitted act in the session history.

    ``seq`` is its admission number (1-based, never reused). ``open`` is True
    while its effect may still be pending. ``failed`` marks an act whose PEP
    knows it had no effect: it keeps its position but fills no step.
    """
    action_class: str
    resource: str = ""
    seq: int = 0
    open: bool = False
    failed: bool = False


class CompositionChecker:
    """Incremental composition closure enforcement.

    Maintains a running set of exercised action classes (for pairwise)
    and an ordered history of admitted acts (for k-tuple checks).

    Thread-safe: all state access is protected by a lock.

    Pairwise check: O(|exercised_classes|) set lookups per action (the
    exercised set is sorted first so that reports are deterministic).
    k-tuple check: O(|k-tuple restrictions|) per action for restrictions
    without persistent steps, which are tracked incrementally as a security
    automaton (the length of the longest prefix the history has matched);
    O(|history| * k) per step of the restriction the candidate matches, for
    each restriction with persistent steps.
    """

    def __init__(
        self,
        restrictions: frozenset[CompositionPair] = frozenset(),
        class_mapping: ActionClassMapping | None = None,
        k_tuple_restrictions: tuple[KTupleRestriction, ...] = (),
        composition_overrides: frozenset[CompositionPair] = frozenset(),
    ) -> None:
        self._restrictions = restrictions
        self._class_mapping = class_mapping or ActionClassMapping()
        self._k_tuple_restrictions = k_tuple_restrictions
        self._composition_overrides = composition_overrides
        self._exercised_classes: set[str] = set()
        self._action_history: list[str] = []
        self._history_entries: list[_HistoryEntry] = []
        self._admissions = 0
        self._open_count = 0
        self._failed_count = 0
        # Automaton state per ordered restriction without persistent steps:
        # how many of its steps the history has matched, greedily.
        self._progress = [0] * len(k_tuple_restrictions)
        self._lock = threading.Lock()
        # Shared by all PDPs that use this session's history.
        self.session_lock = threading.RLock()

    def _overridden(self, pair: CompositionPair) -> bool:
        """Pairs are unordered: an intent override lifts a pair in either orientation."""
        return pair in self._composition_overrides or pair[::-1] in self._composition_overrides

    def holds_pairs(self, pairs) -> bool:
        """True if every pair (in either orientation) is one this session checks.

        The session's composition set is one set for every principal; a PDP
        refuses an envelope whose pairs this checker does not hold (Theorem
        "composition soundness", assumption iii).
        """
        return all(p in self._restrictions or p[::-1] in self._restrictions for p in pairs)

    def _evaluate_unlocked(self, action_class: str, resource: str) -> CompositionCheckResult:
        violations: list[CompositionPair] = []
        k_tuple_violations: list[CompositionSequence] = []
        k_tuple_violation_ids: list[tuple] = []
        pending: list[CompositionSequence] = []

        # --- Pairwise check ---
        # Composition overrides allow pre-authorized pairs to bypass
        # pairwise restrictions. This implements the paper's model where
        # the declared intent (C6) can exempt a pair from composition
        # closure (C2b) for declared workflows.
        #
        # Iterate in sorted order so the reported violation tuple is
        # deterministic across processes. Set iteration order depends on
        # string hash randomization, which would otherwise make the
        # emitted evaluation artifacts differ run to run. Admissibility
        # itself depends only on whether the list is empty, so this
        # affects reporting order only.
        for exercised in sorted(self._exercised_classes):
            pair_fwd = (exercised, action_class)
            if pair_fwd in self._restrictions and not self._overridden(pair_fwd):
                violations.append(pair_fwd)
            pair_rev = (action_class, exercised)
            if pair_rev in self._restrictions and not self._overridden(pair_rev):
                violations.append(pair_rev)

        # --- k-tuple check ---
        if self._k_tuple_restrictions:
            candidate = _HistoryEntry(action_class=action_class, resource=resource)
            open_entries = [e for e in self._history_entries if e.open] if self._open_count else []
            effective = self._effective_history_unlocked()
            completed_approvable = True
            for idx, restriction in enumerate(self._k_tuple_restrictions):
                # The candidate completes the sequence if some realization uses
                # it as one of its elements. Before any approved completion this
                # is "the history realizes it with the candidate but not without";
                # after one, every further completing act needs its own approval.
                if restriction.persistent_steps:
                    completes = _completes_with(effective, candidate, restriction)
                else:
                    last = restriction.k - 1
                    completes = (self._progress[idx] >= last
                                 and restriction.step_matches(last, action_class, resource))
                if completes:
                    k_tuple_violations.append(restriction.sequence)
                    k_tuple_violation_ids.append(restriction.identity)
                    completed_approvable = completed_approvable and restriction.approvable
                # Checked whether or not the candidate completes the sequence: an
                # approval lifts a completion, never the effect-order hold.
                if open_entries and _held_back_by_open_act(open_entries, candidate, restriction):
                    pending.append(restriction.sequence)

        return CompositionCheckResult(
            allowed=not violations and not k_tuple_violations and not pending,
            violations=tuple(violations),
            action_class=action_class,
            k_tuple_violations=tuple(k_tuple_violations),
            k_tuple_violation_ids=tuple(k_tuple_violation_ids),
            pending=tuple(pending),
            # Only completions of approvable ordered restrictions can be lifted
            # by an approval; never a pair and never a pending hold-back.
            requestable=(bool(k_tuple_violations) and not violations and not pending
                         and completed_approvable),
        )

    def check(self, action_type: str, resource: str = "") -> CompositionCheckResult:
        """Check if adding this action violates composition closure.

        Does NOT record the action — call record() once it is admitted.
        """
        action_class = self._class_mapping.classify(action_type)
        with self._lock:
            return self._evaluate_unlocked(action_class, resource)

    def _record_unlocked(
        self, action_type: str, action_class: str, resource: str, open_: bool,
    ) -> int:
        self._admissions += 1
        self._exercised_classes.add(action_class)
        self._action_history.append(action_type)
        self._history_entries.append(_HistoryEntry(
            action_class=action_class, resource=resource,
            seq=self._admissions, open=open_,
        ))
        if open_:
            self._open_count += 1
        for idx, restriction in enumerate(self._k_tuple_restrictions):
            p = self._progress[idx]
            if (not restriction.persistent_steps and p < restriction.k
                    and restriction.step_matches(p, action_class, resource)):
                self._progress[idx] = p + 1
        return self._admissions

    def _effective_history_unlocked(self) -> list[_HistoryEntry]:
        """The acts that can fill steps: every admitted act except failed ones.

        Relative order is kept, so positions compare as in the full history.
        """
        if not self._failed_count:
            return self._history_entries
        return [e for e in self._history_entries if not e.failed]

    def _recompute_progress_unlocked(self) -> None:
        for idx, restriction in enumerate(self._k_tuple_restrictions):
            p = 0
            for e in self._effective_history_unlocked():
                if p < restriction.k and restriction.step_matches(p, e.action_class, e.resource):
                    p += 1
            self._progress[idx] = p

    def record(self, action_type: str, resource: str = "", *, open: bool = False,
               at: int | None = None) -> int:
        """Record an admitted action and return its admission number.

        Pass ``open=True`` when the action's effect may happen after the call
        that admitted it returns; report its outcome with report_outcome().
        Pass ``at`` (the admission count the decision was made on) so that a
        decision taken on a stale view of the history, by a PDP that shares
        this checker with another, is refused rather than recorded: the
        position it names is already taken (StalePositionError).
        """
        action_class = self._class_mapping.classify(action_type)
        with self._lock:
            if at is not None and at != self._admissions:
                raise StalePositionError(
                    f"decision taken at position {at}, history is at {self._admissions}")
            return self._record_unlocked(action_type, action_class, resource, open)

    def check_and_record(
        self, action_type: str, resource: str = "", *, open: bool = False,
    ) -> CompositionCheckResult:
        """Check then record if allowed. Atomic under lock."""
        action_class = self._class_mapping.classify(action_type)
        with self._lock:
            result = self._evaluate_unlocked(action_class, resource)
            if result.allowed:
                self._record_unlocked(action_type, action_class, resource, open)
        return result

    def report_outcome(self, seq: int, *, failed: bool = False) -> None:
        """Close an open act: its effect happened (default) or never will.

        Report ``failed`` only when the act is known to have had no effect (the
        resource rejected it before acting). A timeout, a lost response or a
        crash is not such knowledge: leave the act open. A wrong ``failed``
        breaks the effect-order guarantee, and so does reporting completion
        before every effect of the act has happened.

        A failed act keeps its position in the history, so later positions and
        approvals bound to them are unchanged, but it fills no step and adds
        no action class. Only an open act can be closed, and only once.
        """
        with self.session_lock, self._lock:
            for entry in self._history_entries:
                if entry.seq == seq:
                    if not entry.open:
                        raise ValueError(f"act {seq} is not open")
                    self._open_count -= 1
                    entry.open = False
                    if failed:
                        entry.failed = True
                        self._failed_count += 1
                        self._exercised_classes = {
                            e.action_class for e in self._history_entries if not e.failed
                        }
                        self._recompute_progress_unlocked()
                    return
            raise KeyError(f"no act with admission number {seq}")

    def outcome(self, seq: int) -> str:
        """``open``, ``completed`` or ``failed`` for the act admitted as ``seq``."""
        with self._lock:
            for entry in self._history_entries:
                if entry.seq == seq:
                    return "failed" if entry.failed else "open" if entry.open else "completed"
            raise KeyError(f"no act with admission number {seq}")

    @property
    def admission_count(self) -> int:
        """Number of acts admitted so far in the session (never decreases)."""
        with self._lock:
            return self._admissions

    @property
    def open_acts(self) -> tuple[int, ...]:
        with self._lock:
            return tuple(e.seq for e in self._history_entries if e.open)

    @property
    def exercised_classes(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._exercised_classes)

    @property
    def action_history(self) -> list[str]:
        """Action types of every admitted act, in admission order, failed ones included."""
        with self._lock:
            return list(self._action_history)

    def reset(self) -> None:
        with self._lock:
            self._exercised_classes.clear()
            self._action_history.clear()
            self._history_entries.clear()
            self._open_count = 0
            self._failed_count = 0
            self._progress = [0] * len(self._k_tuple_restrictions)


def _realizes(
    history: list[_HistoryEntry], restriction: KTupleRestriction, upto: int | None = None,
) -> bool:
    """True if the history realizes the restriction's sequence, in effect order.

    With ``upto``, only its first ``upto`` steps.

    Each non-persistent step takes effect at the position of the act that
    fills it. A persistent step takes effect at its act's position and at
    every later point, so it may be filled by an act admitted earlier than
    the step before it; the same act may fill several persistent steps.

    Greedy over steps, keeping the earliest point at which the prefix can be
    realized (a position plus a count of infinitesimal steps after it):
    choosing the earliest point never prevents a later step from matching,
    so the greedy choice is optimal. Without persistent steps this is the
    ordered-subsequence test.
    """
    persistent = restriction.persistent_steps
    pos = -1  # position of the point reached so far (offsets after it are implicit)
    first_match: dict[int, int] = {}
    if persistent:
        for i, e in enumerate(history):
            for step in persistent:
                if step not in first_match and restriction.step_matches(
                    step, e.action_class, e.resource,
                ):
                    first_match[step] = i
    for step in range(restriction.k if upto is None else upto):
        if step in persistent and first_match.get(step, len(history)) <= pos:
            continue  # in effect since an earlier act: fills the step just after pos
        # Earliest act after pos that fills the step; scans are monotone in pos,
        # so without persistent steps the whole test is one pass over history.
        i = pos + 1
        while i < len(history) and not restriction.step_matches(
            step, history[i].action_class, history[i].resource,
        ):
            i += 1
        if i == len(history):
            return False
        pos = i
    return True


def check_liveness(
    mapped_classes,
    restrictions=(),
    k_tuple_restrictions=(),
) -> list[str]:
    """Restrictions no mapped tool can exercise (empty if every one is live).

    ``mapped_classes`` are the action classes the deployment's tools map to. A
    pair with a class no tool maps to, or an ordered restriction with a step no
    tool can fill, is never exercised: it covers its outcome on paper only
    (Section "authoring", the live column of its table). Run it with the
    containment check when a session is created, and report what it names.
    """
    classes = set(mapped_classes)
    problems: list[str] = []
    for pair in sorted(restrictions):
        missing = [c for c in pair if c not in classes]
        if missing:
            problems.append(f"pair {pair}: no tool maps to {', '.join(missing)}")
    for restriction in k_tuple_restrictions:
        missing = sorted({c for c in restriction.sequence if c not in classes})
        if missing:
            problems.append(
                f"ordered restriction {restriction.sequence}: no tool maps to {', '.join(missing)}")
    return problems


def _completes_with(
    history: list[_HistoryEntry],
    candidate: _HistoryEntry,
    restriction: KTupleRestriction,
) -> bool:
    """True if some realization of the restriction uses the candidate.

    The candidate is admitted after every act of the history, so it fills some
    step j at the last position; the steps before j must be realized by the
    history, and every step after j must be persistent and filled by an act in
    effect after the candidate's position (any act of the history or the
    candidate itself), at points between it and the end.
    """
    for j in restriction.matched_steps(candidate.action_class, candidate.resource):
        later = range(j + 1, restriction.k)
        if any(s not in restriction.persistent_steps for s in later):
            continue
        acts = history + [candidate]
        if not all(any(restriction.step_matches(s, e.action_class, e.resource) for e in acts)
                   for s in later):
            continue
        if j == 0 or _realizes(history, restriction, upto=j):
            return True
    return False


def _is_subsequence_match(
    history: list[_HistoryEntry],
    restriction: KTupleRestriction,
) -> bool:
    """Ordered-subsequence test (kept for callers; see _realizes)."""
    return _realizes(history, restriction)


def _held_back_by_open_act(
    history: list[_HistoryEntry],
    candidate: _HistoryEntry,
    restriction: KTupleRestriction,
) -> bool:
    """Effect-order invariant for one ordered restriction.

    While an act matching a step of the restriction is open, the candidate is
    held back if it also matches a step of it, unless both match exactly one
    step and it is the same one (their effects can then land in either order
    without changing which steps are filled).
    """
    candidate_steps = restriction.matched_steps(candidate.action_class, candidate.resource)
    if not candidate_steps:
        return False
    for entry in history:
        if not entry.open:
            continue
        entry_steps = restriction.matched_steps(entry.action_class, entry.resource)
        if not entry_steps:
            continue
        if len(candidate_steps) == 1 and candidate_steps == entry_steps:
            continue
        return True
    return False


@dataclass(frozen=True)
class CompositionCheckResult:
    allowed: bool
    violations: tuple[CompositionPair, ...] = ()
    action_class: str = ""
    k_tuple_violations: tuple[CompositionSequence, ...] = ()
    # The full identity of each completed restriction (KTupleRestriction.identity).
    k_tuple_violation_ids: tuple[tuple, ...] = ()
    # Ordered restrictions the candidate is held back for by an open act.
    pending: tuple[CompositionSequence, ...] = ()
    # The denial can be lifted by an approval naming every sequence it completes.
    requestable: bool = False
