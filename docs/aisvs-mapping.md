# APC against OWASP AISVS 1.0 runtime requirements

Mapping referred to in Section 7.1 of the revised manuscript. It covers the AISVS 1.0
requirements that speak about delegation, approval and composition at runtime; requirements are abridged. "Met"
means met by the APC mechanism named; "partial" means met in part. Section and condition numbers refer to the
revised manuscript.

| AISVS | Requirement (abridged) | APC | How |
| --- | --- | --- | --- |
| C5.2.5 | PDP isolated from the agent's execution environment | partial | Met by the AuthZEN realization, whose PDP is a separate service. In the LangGraph case study the PDP runs in the agent's process, so assumption T1 holds against the model, not against the agent runtime. |
| C9.5.1 | Runtime authorization of which tools an agent invokes and which parameter values it supplies | partial | Tools and resources by scope (C2a). Parameter values only through an optional validator, not evaluated in the paper. |
| C9.5.2 | Integrity-protected, scope-limited delegation token enforced at every downstream call | met | Signed envelope narrowed at each hop (Definition 4.4), checked on every call (C1, C2a). |
| C9.5.3 | Access control decided by application logic or a policy engine, never by the model | met | The PDP decides outside the model (Section 5.1). |
| C9.5.5 | Inter-agent delegation restricted by explicit policy | met | Role scopes, budgets and the depth ceiling (C2a, C2c). |
| C9.5.6 | Re-evaluation on every privileged action in long-running sessions | met | Every call is decided against the current history. The policy is pinned per session, so a policy change reaches a running session only by revoking its envelope. |
| C9.2.3–4 | Reversibility classes enforced at runtime | partial | Irreversibility enters the impact score (C4) and the budget (C2c). |
| C9.2.8 | Approvals bound to parameters, requester identity, context and a single-use nonce | met | C4 (Section 5.3). Single use comes from consuming the token and binding it to a history position, not from a nonce. The approval binds a resource name, not its content. |
| C9.2.10 | Chains enforce the highest-impact classification present | partial | Consumption is charged to the whole chain (C2c). |
| C10.2.5 | Per-invocation MCP access control on the tool and its arguments | partial | The gateway decides every invocation. Arguments are covered as for C9.5.1. |

Ten requirements (C9.2.3 and C9.2.4 counted as one): five met, five in part.

Not required by AISVS, provided by APC: composition closure over the session history (C2b), decisions in effect
order, consumption shared across the delegation chain (C9.1.2 asks for per-execution budgets), and a blast radius that does not grow along the chain.
