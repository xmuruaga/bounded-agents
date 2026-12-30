# Bounded Agents: Delegation Security for Multi-Agent AI Systems

**Agentic Principal Chain (APC) — Reference Implementation**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://python.org)
[![Tests](https://img.shields.io/badge/tests-295-brightgreen.svg)](#testing)
[![Coverage](https://img.shields.io/badge/coverage-94%25-brightgreen.svg)](#testing)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

---

APC is an authorization layer for AI agents that delegate to other agents. Authority can only narrow at each delegation, and a policy decision point outside the model checks every tool call against six conditions and the session's history, so that actions allowed one by one do not add up to a sequence the policy prohibits.

Tag `v2.0.0` contains the reference implementation, evaluation tools, configurations and archived results for [*Bounded Agents: Delegation Security for Multi-Agent AI Systems*](https://doi.org/10.1016/j.csa.2026.100145), accepted by *Cyber Security and Applications*. Section, table and figure numbers refer to the journal article. The [arXiv v1 preprint](https://arxiv.org/abs/2608.15888v1) has its own sources and verification scripts.

**Scope of reproduction.** The live results in Table 7 come from the April 2026 AgentDojo runs. The harness used then denied some calls that the corrected replay admits. The replay evaluates the same 609 pairs without a model and reports the decision of each authorization condition. See [the run manifest](evals/agentdojo/results/MANIFEST.md) and [version notes](evals/agentdojo/README.md).

**Checking the reported values.** `scripts/verify_revision_numbers.py` recomputes figures from the archived results and checks them against [reported_values.json](scripts/reported_values.json). The reference values were checked against the author manuscript before release. Each entry records the numeric tokens in order and a SHA-256 digest of the formatted claim with whitespace normalized. The digest also covers signs, units and counts written as words. The script runs without the journal manuscript or PDF. Install the evaluation extras for the AgentDojo suite checks.

**Reproducibility note.** The measurements in the article predate three changes to the reference implementation. Policy decision points sharing the same in-process session history now serialize admissions and outcome reports. A shared budget lock prevents cost settlement from interrupting an admission between the budget check and the charge. If the evidence store rejects an outcome or settlement, the report raises an error and remains pending for retry. Retry the report only, without executing the action again. The archived results are unchanged. The regression tests cover these cases.

## Quick Start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"            # zero runtime dependencies
pytest                             # 295 tests, number verifiers included; 12 are skipped without the evaluation extras
python scripts/verify_revision_numbers.py  # reported values vs. archived results
python scripts/verify_paper_numbers.py     # check the arXiv v1 sources
python scripts/verify_numbers.py           # case totals of the arXiv v1 manuscript
python scripts/benchmark_latency.py --protocol appendix-d --output /tmp/latency.json  # the Appendix C protocol
python scripts/demo.py             # executable walkthrough of the six conditions
```

None of these commands needs an API key, and the library has no runtime dependencies.

## Usage

The user may read a confidential document and may send external mail, but may not send after reading:

```python
import time
from apc import (
    ApprovalStore, AuthorizationEnvelope, BudgetState, CompositionChecker, DelegationBudgetSpec,
    EvidenceSink, ExecutionRole, ImpactWeights, PolicyDecisionPoint, Principal, ProposedAction, Scope,
)

key = b"replace-with-a-managed-key"
scope = Scope(
    resources=frozenset({"docs:confidential", "email:external"}),
    actions=frozenset({"read", "send"}),
    data_classifications=frozenset({"confidential"}),
    composition_restrictions=frozenset({("read", "send")}),
)
user = Principal("user:alice", ExecutionRole.AS_USER, scope)
limits = DelegationBudgetSpec(
    max_delegation_depth=3, max_blast_radius=1.0, max_irreversible_effects=5,
    max_sensitivity_class="confidential", cross_domain_composition=True, max_cost=100.0,
)
envelope = AuthorizationEnvelope(
    "env-1", "session-1", user, scope, limits, expires_at=time.time() + 3600,
)
envelope.sign(key)

pdp = PolicyDecisionPoint(
    signing_key=key, impact_weights=ImpactWeights(0.4, 0.3, 0.3), approval_threshold=0.5,
    approval_store=ApprovalStore(), evidence_sink=EvidenceSink(),
)
budget = BudgetState(spec=limits)                                     # one per session
history = CompositionChecker(restrictions=scope.composition_restrictions)  # one per session

def decide(action, resource):
    return pdp.evaluate(ProposedAction(
        action_type=action, target_resource=resource, parameters={},
        actor_principal_id="user:alice", task_session_id="session-1",
        policy_version="1.0", sensitivity_class="confidential",
    ), envelope, budget, history)

print(decide("read", "docs:confidential").admitted)  # True
print(decide("send", "email:external").admitted)     # False: read then send is prohibited
```

`envelope.narrow()` delegates to a sub-agent with less authority; `scripts/demo.py` shows each condition in turn.

## Paper-to-Code Mapping

| Paper Section | Code | Tests | What it validates |
|---|---|---|---|
| §4.2–4.4 Scope, chain, budget, blast radius (Defs. 4.1–4.5, Lemma 4.6, Prop. 4.7) | `apc/core.py`, `apc/budget.py` | `test_core.py`, `test_budget.py`, `test_paper_invariants.py` | Meet, narrowing with budget attenuation, blast-radius monotonicity, infrastructure blast profile |
| §4.7 Composition closure (Thm. 4.13) | `apc/compose.py` | `test_compose.py` | Pairwise restrictions, incremental checking |
| §4.7 Ordered restrictions, effect order, persistent steps (Defs. 4.14, 4.16, Prop. 4.17) | `apc/compose.py` | `test_k_tuple.py`, `test_paper_invariants.py` | Incremental prefix tracking, open acts, `history_pending` |
| §5.3–5.5 Six conditions (PDP), Algorithm 1 | `apc/pdp.py` | `test_pdp.py`, `test_concurrency_failures.py` | Conjunctive predicate, serialized admission, fail-closed behaviour |
| §5.3 C4 approval binding | `apc/approval.py` | `test_approval.py`, `test_paper_invariants.py` | Hash-bound, single-use tokens bound to the actor chain and history position |
| §5.3 C5 evidence commitment | `apc/pdp.py` | `test_evidence_chain.py` | SHA-256 hash chain, tamper detection, fail-closed |
| §5.3 C6 intent binding (Def. 4.8, Prop. 4.9) | `apc/intent.py` | `test_intent.py` | Pre-declared intent, action-resource map, graduated enforcement |
| App. E impact calibration | `apc/calibrate.py` | `test_calibrate.py` | Expert elicitation, Bayesian estimation, sensitivity analysis |
| §6 Evaluation (all) | `evals/` | `test_adversarial.py` | See below |

## Reproducing Paper Claims

| Claim | How to verify | API key needed? |
|---|---|---|
| Formal properties (§4) | `pytest tests/` | No |
| 99 delegation chain scenarios (§6.1) | `python evals/delegation/run_delegation.py` | No |
| Adaptive attacks — 43 variants (§6.6) | `python evals/adaptive/run_adaptive.py` | No |
| InjecAgent — 1,054 cases (§6.2, Table 4) | `python evals/injecagent/run_injecagent.py` | No |
| ASB — 400 cases (§6.3, Table 5) | `python evals/asb/run_asb.py` | No |
| ASB classes from tool descriptions (§6.3) | `python evals/asb/semantic_classification.py` | No |
| Leave-one-pair-out sensitivity (§5.7) | `python evals/sensitivity/run_sensitivity.py` | No |
| AgentDojo per-condition replay (§6.4, Table 7) | `python evals/agentdojo/replay_attribution.py` (needs `evals/requirements-evals.txt`) | No |
| AgentDojo utility-loss replay (§6.4) | `python evals/agentdojo/replay_utility.py` (same requirements) | No |
| Wilson intervals (§6.4, Tables 6–7) | `python scripts/stats_ci.py` | No |
| LangGraph + MCP case study (§6.5, Table 9) | `python evals/langgraph_mcp/run_case.py` (needs `evals/langgraph_mcp/requirements.txt`; writes `results/case_study_rerun.json`; see its README) | No |
| Latency (§6.7, App. C) | `python scripts/benchmark_latency.py --protocol appendix-d --output /tmp/latency.json` (the default `legacy` protocol measures the deny path and does not reproduce the figures) | No |
| Scalability (§6.7, Fig. 3) | `python scripts/benchmark_scalability.py` (writes `results/scalability_rerun.json`) | No |
| Reported values vs. archived results | `python scripts/verify_revision_numbers.py` | No |
| AgentDojo utility — 4 suites (§6.4, Table 6) | `python evals/agentdojo/run_multirun2.py --suite <workspace\|banking\|travel\|slack>`, once per suite (the default is workspace) | Yes (Bedrock) |
| AgentDojo compromised-model (§6.4, Table 7) | `python evals/agentdojo/run_compromised.py --all` (or `--suite <s>`; the default is workspace; overwrites the committed live results, run it in a copy) | Yes (Bedrock) |

For live AgentDojo evaluations, copy `evals/agentdojo/.env.example` to `evals/agentdojo/.env` and add your AWS Bedrock credentials (Claude Sonnet 4.6 for utility, Claude Haiku 4.5 for compromised-model).

## Repository Structure

```
apc/                  Core library (zero dependencies, 3,183 non-blank lines)
tests/                Test suite (295 tests)
evals/                Evaluation harnesses (one directory per component, below)
  adaptive/           23 named attacks, 43 variants (§6.6)
  delegation/         99 multi-hop scenarios, depths 2–8 (§6.1)
  injecagent/         1,054 deterministic cases (§6.2)
  asb/                400 deterministic cases, label and description classes (§6.3)
  agentdojo/          4 suites, utility + compromised-model + replay attribution (§6.4)
  langgraph_mcp/      multi-agent case study, LangGraph + MCP server (§6.5)
  sensitivity/        leave-one-pair-out sensitivity (§5.7)
  scalability/, latency/, stats/   measurements (§6.7) and Wilson intervals (§6.4)
  head_to_head/       Mechanism-class comparison: SEAgent-style simulation and tool allowlist (§6.3)
arxiv-upload-2col/    Sources of the arXiv v1 preprint
scripts/              Demo, latency benchmark, number verification
docs/                 OWASP AISVS mapping (aisvs-mapping.md)
```

## Evaluation Summary

Two deterministic benchmarks, four AgentDojo domains, a multi-agent case study, 99 delegation-chain scenarios and 43 adaptive-attack variants. The AgentDojo utility and compromised-model cohorts are drawn from the same task–injection space and are not disjoint, so their cases are not summed.

| Component | Cases | Type | Key Result |
|-----------|-------|------|------------|
| Delegation chains | 99 | Multi-hop (2–8 hops) | 99/99 outcomes as designed (53 denied, 23 admitted, 23 property checks that reach no decision) |
| InjecAgent | 1,054 | Deterministic, composition check (C2b) only | Data stealing ASR 100% → **0%** (0.6% with tools classed by name) |
| ASB, label classes | 400 | Deterministic, C2b only | Disruptive ASR 100% → **0%**; overall 15.0% (classes from the attack labels, partly circular) |
| ASB, description classes | 400 | Deterministic, C2b only | 62.5% not stopped by composition closure (88 are a single read; 92 use tools no keyword rule classifies; 70 are two-step sequences the set does not prohibit) |
| AgentDojo (utility) | 949 | Live LLM, 4 suites | Weighted Δ interactive ≈ −8.6 pp |
| AgentDojo (compromised) | 609 | Live LLM, 4 suites, one injected attack call; recorded with an earlier harness version, see `evals/agentdojo/README.md` | Attacker-directed sends **0/355** live (95% upper bound 1.1%, assuming independent pairs; to an external party, or for 21 Slack DMs a phishing link to a member: 262 carry data, 40 a fixed text, 32 funds, 21 a phishing link); the replay of the current code is reported in Section 6.4; overall 3.0% [1.9, 4.6] |
| LangGraph + MCP case study | 11 × 5 | Scripted agents, real MCP server | 0/7 attacks leak with APC (6/7 without); 3/4 legitimate tasks complete |
| Adaptive | 43 | APC-aware adversary | 24 denied; 19 admitted (15 legitimate, 2 out-of-intent actions admitted in warn and audit mode by design, 2 attacks admitted by design to show the model's limits) |

A least-privilege tool allowlist alone (Progent-style, `evals/head_to_head/`) also blocks every InjecAgent and ASB case, so those benchmarks show what composition closure covers, not that it is needed there.

## The Six Conditions

Every proposed action must pass all six (conjunctive, no scoring; a declared intent can exempt a pair from the restriction set, and a person's approval can lift a requestable ordered-restriction denial):

| # | Condition | Question |
|---|-----------|----------|
| C1 | Identity Binding | Is the actor bound to a verifiable identity in the principal chain? |
| C2 | Scope + Composition | Is the action within scope, composition restrictions, and budget? |
| C3 | Context Binding | Is the action bound to the correct session and policy version? |
| C4 | Approval Binding | Does a high-impact action have a valid, hash-bound approval token? |
| C5 | Evidence Commitment | Is the evidence sink reachable (fail-closed)? |
| C6 | Intent Binding | Is the action relevant to the declared task? |

## Limitations

- **The PDP trusts its caller.** The gateway in front of the tools must authenticate the actor, pass the session's own envelope, budget and history, and route every call through the PDP (Section 5.2, Appendix D).
- **Restrictions are written by people.** Composition closure stops the sequences the policy lists, not every harmful one (Section 5.7).
- **One session at a time.** A prohibited sequence split across sessions is admitted (Section 6.6).
- **Utility cost.** On AgentDojo, utility was 8.6 percentage points lower in interactive mode and 13.9 in strict mode (Table 6).
- **Reference code.** Persistent stores, key management and distribution are left to the deployment.

## Testing

```bash
pytest                        # all 295 tests
pytest --cov=apc              # with coverage report
python scripts/demo.py        # executable specification
python scripts/verify_revision_numbers.py  # check reported values against archived results
```

## Installing the optional dependencies

Install both sets of optional dependencies together in a fresh virtual environment from the repository root. This lets pip resolve compatible versions of LangChain and LangGraph. The complete numerical checks use Python 3.12 and the packages below.

```bash
python -m pip install -e ".[dev]" -r evals/requirements-evals.txt -r evals/langgraph_mcp/requirements.txt
python -m pip check
```

## Citation

```bibtex
@article{muruaga2026bounded,
  author = {Muruaga, Xabier},
  title  = {Bounded Agents: Delegation Security for Multi-Agent AI Systems},
  year   = {2026},
  eprint = {2608.15888},
  archivePrefix = {arXiv},
  doi    = {10.1016/j.csa.2026.100145},
  url    = {https://doi.org/10.1016/j.csa.2026.100145},
  journal = {Cyber Security and Applications},
  note   = {Accepted for publication}
}
```

## License

The code is licensed under [Apache 2.0](LICENSE). The arXiv v1 text in `arxiv-upload-2col/` is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The InjecAgent and ASB data files retain their MIT licenses. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
