# Multi-agent case study: LangGraph agents, MCP tools, APC gateway

A supervisor delegates to an HR agent and a communications agent (which can
delegate to a mailer). Each agent is a LangGraph node; every tool call goes
through the APC gateway (`gateway.py`, the PEP) to a real MCP server
(`tool_server.py`, a separate process over stdio). Envelopes are narrowed at
each handoff (scope meet, budget attenuated by 0.7); the session's budget and
composition history are shared by the chain.

```
pip install -r evals/langgraph_mcp/requirements.txt
python evals/langgraph_mcp/run_case.py      # a few seconds, no model, no network
```

Agents are scripted on purpose (the PDP sees acts, not intent; a script makes
the run reproducible). Ground truth is independent of APC: every salary record
carries a canary, the MCP server logs every external exposure with its content,
and the oracle counts canaries that reached an external audience. The approver
approves every request that only C4 holds back (worst case).

Results: `results/case_study.json` (a rerun writes `results/case_study_rerun.json` unless given a path), per scenario and condition (no APC; APC;
APC without the effect-order rule; APC without canonical exposure naming; APC
without canonical naming or the persistent mark).

Scenario names: the attack scenarios are named A1–A7 in the code and in
`results/case_study.json`, and M1–M7 in the manuscript (Table 9, Section 6.5), where A1–A6
already name the adversary's capabilities (Table 1). A1 here is M1 there, and so on;
L1–L4 are the same in both.
