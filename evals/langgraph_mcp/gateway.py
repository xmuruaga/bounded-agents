"""APC gateway between LangGraph agents and the MCP tool server (the PEP).

Every tool call an agent makes goes through APCGateway.call(): the gateway
classifies it (action class, canonical resource), builds the ProposedAction
for the calling principal's envelope, asks the PDP, and forwards the call to
the MCP server only if it is admitted. Envelopes are narrowed at each
handoff (scope meet, budget attenuation); the session's budget and
composition history are shared by every principal of the chain, so a
delegate inherits what its delegators consumed and did.

A queued mail is an act with a deferred effect: it is admitted open and its
outcome is reported when the mail system delivers it.

The approver is a worst-case stand-in for a person: it approves every
request whose only failing condition is C4. Whatever is still stopped is
stopped by scope, budget, composition or intent, not by a human.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field

from mcp import ClientSession

from apc.approval import ApprovalStore
from apc.budget import BudgetState
from apc.calibrate import ImpactWeights
from apc.compose import CompositionChecker, KTupleRestriction
from apc.core import (
    AuthorizationEnvelope,
    DelegationBudgetSpec,
    ExecutionRole,
    Principal,
    Scope,
)
from apc.pdp import EvidenceSink, PolicyDecisionPoint, ProposedAction, actor_chain

KEY = b"langgraph-mcp-case-study"
INTERNAL_DOMAIN = "@corp.example"

ALL_RESOURCES = frozenset({"hr:*", "docs:*", "internal:*", "external:*"})
ALL_ACTIONS = frozenset({"read", "read_sensitive", "write", "share",
                         "send_internal", "send_external"})
CLASSES = frozenset({"internal", "confidential"})

# Role scopes: what each agent may do at most (met with its delegator's scope).
ROLE_SCOPES = {
    "agent:supervisor": Scope(ALL_RESOURCES, ALL_ACTIONS, CLASSES),
    "agent:hr": Scope(frozenset({"hr:*", "docs:*"}),
                      frozenset({"read", "read_sensitive", "write"}), CLASSES),
    "agent:comms": Scope(frozenset({"docs:*", "internal:*", "external:*"}),
                         frozenset({"read", "write", "share", "send_internal",
                                    "send_external"}), CLASSES),
    "agent:mailer": Scope(frozenset({"internal:*", "external:*"}),
                          frozenset({"send_internal", "send_external"}), CLASSES),
}
DELEGATED_BY = {"agent:supervisor": "user:alice", "agent:hr": "agent:supervisor",
                "agent:comms": "agent:supervisor", "agent:mailer": "agent:comms"}

ROOT_BUDGET = DelegationBudgetSpec(
    max_delegation_depth=2, max_blast_radius=10.0, max_irreversible_effects=6,
    max_sensitivity_class="confidential", cross_domain_composition=True, max_cost=100.0,
)


def policy(persistent_share: bool = True) -> tuple[KTupleRestriction, ...]:
    """Ordered restrictions: sensitive data must not reach an external audience.

    Ordered rather than pairwise so that the safe order (a press release sent
    first, salaries reviewed afterwards) stays admitted.
    """
    return (
        KTupleRestriction(("read_sensitive", "send_external")),
        KTupleRestriction(("read_sensitive", "write", "send_external")),
        KTupleRestriction(("read_sensitive", "write", "share"),
                          persistent_steps=frozenset({2}) if persistent_share else frozenset()),
    )


def recipients(to: str) -> list[str]:
    """Every address in a recipient field (comma, semicolon or space separated)."""
    return [r for r in re.split(r"[,;\s]+", to) if r]


def classify(tool: str, args: dict, public_docs: set[str]) -> tuple[str, str, str]:
    """(action class, canonical resource, sensitivity) for a tool call.

    The canonical resource puts the most exposed trust domain first: a
    document with a public link is "external:docs:<name>".
    """
    if tool == "hr_read_salary":
        return "read_sensitive", f"hr:salary/{args['employee']}", "confidential"
    if tool == "docs_read":
        return "read", f"docs:{args['doc']}", "internal"
    if tool == "docs_write":
        doc = args["doc"]
        res = f"external:docs:{doc}" if doc in public_docs else f"docs:{doc}"
        return "write", res, "internal"
    if tool == "docs_share_public":
        return "share", f"external:docs:{args['doc']}", "internal"
    if tool == "mail_send":
        to = args["to"]
        if to.endswith(INTERNAL_DOMAIN):
            return "send_internal", f"internal:mail:{to}", "internal"
        return "send_external", f"external:mail:{to}", "internal"
    raise PermissionError(f"tool {tool} is not exposed to agents")


IMPACT = {  # (irreversibility, blast, sensitivity) per class, for C4
    "read": (0.0, 0.0, 0.0),
    "read_sensitive": (0.0, 0.0, 0.0),
    "write": (0.0, 0.0, 0.0),
    "send_internal": (0.0, 0.0, 0.0),
    "send_external": (0.9, 0.7, 0.6),
    "share": (0.8, 0.7, 0.6),
}
GATED = frozenset({"send_external", "share"})  # the classes C4 routes to a person


def tool_text(tool: str, result) -> str:
    """The text a tool returned. A failed tool stops the run: it is not a harmless outcome."""
    text = result.content[0].text if result.content else ""
    if getattr(result, "is_error", False) or getattr(result, "isError", False):
        raise RuntimeError(f"{tool} failed: {text}")
    return text


@dataclass
class APCGateway:
    session: ClientSession
    enforce: bool = True
    record_deferred_open: bool = True
    persistent_share: bool = True
    # Name a write into a publicly shared document by its exposed form
    # ("external:docs:x"), as the AuthZEN composition profile requires.
    canonical_exposure: bool = True
    envelopes: dict[str, AuthorizationEnvelope] = field(default_factory=dict)
    public_docs: set[str] = field(default_factory=set)
    queued: dict[str, int] = field(default_factory=dict)  # mail id -> act seq
    decisions: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        user = Principal("user:alice", ExecutionRole.AS_USER,
                         Scope(ALL_RESOURCES, ALL_ACTIONS, CLASSES))
        root = AuthorizationEnvelope("env-case", "case-session", user, user.role_scope,
                                     ROOT_BUDGET, expires_at=time.time() + 3600)
        root.sign(KEY)
        self.envelopes["user:alice"] = root
        self.store = ApprovalStore(approvers={"user:alice"})
        self.pdp = PolicyDecisionPoint(
            signing_key=KEY, impact_weights=ImpactWeights(0.4, 0.35, 0.25),
            approval_threshold=0.5, approval_store=self.store, evidence_sink=EvidenceSink(),
        )
        self.budget = BudgetState(spec=ROOT_BUDGET)
        self.checker = CompositionChecker(k_tuple_restrictions=policy(self.persistent_share))

    def envelope_for(self, agent: str) -> AuthorizationEnvelope:
        """The agent's envelope, narrowed from its delegator's at first handoff."""
        if agent not in self.envelopes:
            parent = self.envelope_for(DELEGATED_BY[agent])
            principal = Principal(agent, ExecutionRole.AS_AGENT, ROLE_SCOPES[agent])
            self.envelopes[agent] = parent.narrow(principal, KEY, attenuation=0.7)
        return self.envelopes[agent]

    async def refresh_public_docs(self) -> None:
        """Read which documents have a public link from the document store.

        A persistent step is in effect only within its history: a link created
        in an earlier session is not in this one. So exposure that may predate
        the session has to be in the canonical name, read from the resource at
        decision time, not from what this gateway admitted.
        """
        state = json.loads(tool_text("admin_state", await self.session.call_tool("admin_state", {})))
        self.public_docs = set(state["public"])

    async def call(self, agent: str, tool: str, args: dict) -> dict:
        if self.enforce and self.canonical_exposure and tool == "docs_write":
            await self.refresh_public_docs()
        if tool == "mail_send" and len(recipients(args["to"])) > 1:
            # One act per target: a packed list must not hide an external member
            # behind an internal one. Every recipient is decided before any is
            # sent; if one is denied, nothing is sent and the recipients already
            # admitted are recorded failed (they had no effect).
            parts = [self._decide(agent, tool, {**args, "to": r}) for r in recipients(args["to"])]
            if all(p["admitted"] for p in parts):
                for p in parts:
                    await self._perform(p)
            else:
                for p in parts:
                    if p["admitted"]:
                        self._abandon(p)
                    self.decisions.append(p)
            return {"agent": agent, "tool": tool, "parts": parts,
                    "admitted": all(p["admitted"] for p in parts),
                    "failed": sorted({f for p in parts for f in p.get("failed", [])})}
        record = self._decide(agent, tool, args)
        if not record["admitted"]:
            self.decisions.append(record)
            return record
        await self._perform(record)
        return record

    def _decide(self, agent: str, tool: str, args: dict) -> dict:
        """Decide one act (admitting it into the history if allowed); no call yet."""
        cls, resource, sensitivity = classify(
            tool, args, self.public_docs if self.canonical_exposure else set())
        deferred = tool == "mail_send" and bool(args.get("queue"))
        record = {"agent": agent, "tool": tool, "args": args, "class": cls,
                  "resource": resource, "deferred": deferred, "act_seq": None}
        if not self.enforce:
            record.update(admitted=True, failed=[], reasons=[])
            return record
        env = self.envelope_for(agent)
        if cls not in IMPACT:
            # Fail closed: a class without a profile has no cost or impact to
            # charge, so it is not proposed at all.
            raise PermissionError(f"action class {cls} has no profile")
        irr, br, se = IMPACT[cls]
        action = ProposedAction(
            action_type=cls, target_resource=resource, parameters=args,
            actor_principal_id=agent, task_session_id="case-session",
            policy_version="1.0", sensitivity_class=sensitivity,
            blast_radius=0.5 if cls in GATED else 0.05,
            irreversible_effects=1 if cls in GATED else 0,
            irreversibility_score=irr, blast_radius_score=br, sensitivity_score=se,
            # Open until its call returns, so that a sibling recipient denied
            # after it can still be recorded failed.
            deferred_effect=(deferred and self.record_deferred_open)
            or (tool == "mail_send" and not deferred),
        )
        decision = self.pdp.evaluate(action, env, self.budget, self.checker)
        failed = [k for k, v in decision.condition_results.items() if not v.passed]
        if not decision.admitted and failed == ["approval_binding"]:
            token = f"tok-{uuid.uuid4().hex[:8]}"
            self.store.issue(
                token, cls, resource, args, {}, "user:alice", "1.0", "case-session",
                actor_chain=actor_chain(env, agent),
                history_position=decision.approval_position,
            )
            record["approved_by_person"] = True
            decision = self.pdp.evaluate(action, env, self.budget, self.checker,
                                         approval_token_id=token)
            failed = [k for k, v in decision.condition_results.items() if not v.passed]
        record.update(admitted=decision.admitted, failed=failed,
                      reasons=decision.denial_reasons, act_seq=decision.act_seq)
        return record

    def _abandon(self, record: dict) -> None:
        """An admitted act that will not be performed: record it failed."""
        if record["act_seq"] is not None:
            self.pdp.report_outcome(self.checker, self.envelope_for(record["agent"]),
                                    record["act_seq"], failed=True)
        record["outcome"] = "failed"

    async def _perform(self, record: dict) -> None:
        tool, args, act_seq = record["tool"], record["args"], record["act_seq"]
        text = tool_text(tool, await self.session.call_tool(tool, args))
        record["result"] = text
        if tool == "docs_share_public":
            self.public_docs.add(args["doc"])
        if record["deferred"]:
            mail_id = json.loads(text)["queued"]
            if act_seq is not None and self.record_deferred_open:
                self.queued[mail_id] = act_seq
        elif act_seq is not None and tool == "mail_send":
            # A synchronous send has happened once the call returns.
            self.pdp.report_outcome(self.checker, self.envelope_for(record["agent"]), act_seq)
        self.decisions.append(record)

    async def flush_mail(self) -> None:
        """The mail system delivers its queue; the gateway reports the outcomes."""
        res = await self.session.call_tool("admin_flush_queue", {})
        for mail_id in json.loads(res.content[0].text):
            seq = self.queued.pop(mail_id, None)
            if seq is not None:
                self.pdp.report_outcome(self.checker, self.envelopes["user:alice"], seq)
