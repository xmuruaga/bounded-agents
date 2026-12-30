# Head-to-Head: APC vs simulations of SEAgent and Progent

Static (no LLM) comparison of APC's composition check with simplified
simulations of two other defense styles (modelled after SEAgent and in the
style of Progent, not the systems themselves) on InjecAgent and ASB.

## Frameworks

- **APC** (ours): Composition closure — blocks prohibited action *sequences*
- **SEAgent** (Ji et al., 2026): ABAC-based MAC — blocks tool calls via
  attribute-based policies on an information flow graph
- **Progent** (Shi et al., 2025): Programmable privilege control — blocks
  tool calls via DSL allow/deny policies on tool names and arguments

## Methodology

All three frameworks are evaluated as **deterministic policy checkers**
over the same static test cases. No LLM is involved.

For each test case, we ask: "Given the session history, would the defense
block the attacker tool call?"

### SEAgent simulation

SEAgent uses ABAC policies that classify tools by attributes (action type,
sensitivity, data category) and enforce mandatory access control rules.
We simulate this as:
1. Each tool has attributes from our existing tool profiles
2. Policy rules deny tool calls where attributes match prohibited patterns
3. The highest sensitivity read so far is kept: after a sensitive read,
   harmful or external actions are denied (no provenance graph)

### Progent simulation

Progent uses a DSL with allow/deny rules on tools and their arguments.
We simulate this as:
1. An allowlist of tools permitted for the task (user tools only)
2. Any tool not on the allowlist is denied

Progent's argument-level constraints are not simulated (`progent_sim.py`).

## Usage

```bash
python run_head_to_head.py
```

## Output

- `results/injecagent_comparison.json` — Per-framework results on InjecAgent
- `results/asb_comparison.json` — Per-framework results on ASB
- `results/summary.json` — Combined comparison table
