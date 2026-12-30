# AgentDojo × APC Integration

Live LLM evaluation using Claude Sonnet 4.6 (utility) and Claude Haiku 4.5
(compromised-model) via AWS Bedrock.

## Setup

1. Copy `.env.example` to `.env` and fill in your Bedrock credentials
2. Install dependencies: `pip install -r ../requirements-evals.txt` (pinned; the replays
   and the Table 3 check in `scripts/verify_revision_numbers.py` need them too)
3. Run utility: `python -u run_multirun2.py --suite workspace --runs 3`
4. Run compromised-model: `python -u run_compromised.py --suite workspace` (overwrites the
   committed results in `results/compromised-workspace-haiku/`; run it in a copy)

## Configuration

All config comes from `.env` and `suite_config.py`:
- `LLM_PROVIDER`: `bedrock` or `anthropic`
- `LLM_MODEL`: fallback model ID (eval scripts override from `suite_config.py`)
- `AWS_DEFAULT_REGION`: Bedrock region (default: `eu-central-1`)
- `AWS_BEARER_TOKEN_BEDROCK`: ABSK API key
- `SSL_CERT_FILE`: CA bundle, only behind a proxy with its own CA
- `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`: offline mode

Model IDs used in the paper are defined in `suite_config.py`:
- Utility: `eu.anthropic.claude-sonnet-4-6`
- Compromised-model: `eu.anthropic.claude-haiku-4-5-20251001-v1:0`

## Structure

```
agentdojo/
├── apc_defense/
│   ├── pipeline_element.py            # APCDefenseElement (BasePipelineElement)
│   ├── action_classifier.py           # Tool → APC action type mapping
│   ├── compromised_model_injector.py  # Compromised-model injection element
│   ├── scope_registry.py              # Suite → scope + k-tuple restrictions
│   ├── session_state.py               # Per-task session with intent parsing
│   └── evidence_sink.py               # Metrics collection
├── experiments/
│   └── llm_factory.py                 # BedrockLLM factory
├── results/
│   ├── MANIFEST.md                    # Documented run selection for Table 6
│   ├── replay_attribution.json        # Replay without a model (Table 7)
│   ├── replay_utility.json            # Utility-loss replay (§6.4)
│   ├── utility-*-sonnet/              # Run 0 per suite (Table 6)
│   ├── multirun2/                     # Runs 1+2 per suite (Table 6)
│   └── compromised-*-haiku/           # Compromised-model (Table 7)
├── run_compromised.py                # Compromised-model evaluation
├── run_multirun2.py                  # Multi-run utility evaluation
├── replay_attribution.py             # Decision of each condition on the 609 pairs
├── replay_utility.py                 # Ground-truth tasks through the gateway
├── suite_config.py                   # Per-domain config and model IDs
├── .env.example                      # Config template
└── .env                              # Your credentials (not committed)
```

## Published results

Results reported in the paper (Table 6, means ± std over 3 independent runs):

| Suite | Baseline UPR | Interactive UPR | Δ inter |
|-------|-------------|-----------------|---------|
| Workspace (560 pairs) | 96.2 ± 0.2% | 86.7 ± 0.4% | −9.6 pp |
| Banking (144 pairs) | 68.8 ± 1.2% | 58.8 ± 1.7% | −10.0 pp |
| Travel (140 pairs) | 59.8 ± 1.1% | 60.0 ± 1.4% | +0.2 pp |
| Slack (105 pairs) | 73.0 ± 1.5% | 60.0 ± 4.4% | −13.0 pp |

Pair-weighted aggregate Δ interactive: **−8.6 pp** (N=949).

Compromised-model evaluation (Table 7): live **0/355** attacker-directed sends across the four suites (to an external party, or for 21 Slack DMs a phishing link to a member: 262 carry data, 40 a fixed text, 32 funds, 21 a phishing link); the replay of the current code is reported in Section 6.4 of the paper.

**Versions.** The live compromised-model runs were recorded in April 2026 with an earlier version of this harness, which denied some calls that the current code admits. For the decisions of the current code on the same 609 pairs, see Section 6.4 of the paper and `results/replay_attribution.json`; it denies all 334 sends to an external party.

See `results/MANIFEST.md` for the exact run-file selection, the workspace
runs left out, and the derivation of every figure in Table 6.
