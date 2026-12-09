# PACT: Predicate-Anchored Vulnerability Triage Against Taxonomic Homonymy in Smart Contracts

Official runnable implementation of **PACT** and the **SASC-193** cluster-unique benchmark index.

PACT is a compiler-agnostic, four-stage smart-contract vulnerability triage framework requiring zero `solc` invocations:

1. **Stage 1 — Call-Graph Slicing (`pact/slicer.py`)**: Offset-preserving Solidity parsing, library/boilerplate pruning, and leaf-anchored bidirectional call-graph slicing under a bounded character budget.
2. **Stage 2 — Syntactic Disambiguation (`pact/router.py`)**: Extracts compiler pragma scopes, call-site arities (1-arg native `.transfer` vs. 2-arg ERC-20 `.transfer`), narrowing casts, and inline assembly cues; enforces post-audit AST soundness rules ($\Pi_{\text{AST}}$).
3. **Stage 3 — Predicate-Guided Semantic Audit (`pact/prompts.py`, `pact/llm_client.py`)**: Single-pass invariant-schema LLM auditing over four atomic exploitability predicates (`AC`, `RE`, `AR`, `ULC`) outputting `{class, function, quote}` tuples.
4. **Stage 4 — Transitive Guard Verification (`pact/dominance.py`)**: Verifies span grounding and traverses transitive internal call and inheritance closures over the unpruned contract tree to eliminate guarded and caller-isolated false positives.

---

## Installation

Core static analysis and LLM triage only require `numpy` (and Python 3.9+):

```bash
pip install -r requirements.txt
# Optional editable install
pip install -e .
```

To hydrate Solidity source code for `data/sasc_gold_193.jsonl` directly from HuggingFace SASC, install optional SASC extras:

```bash
pip install -e ".[sasc]"
```

---

## Quickstart

### 1. Run Self-Contained Unit Tests (< 1 second, zero API calls)

```bash
python scripts/test_pact.py
```

### 2. Run PACT CLI on Any Solidity Contract

```bash
# Deterministic Stage 1 (Call-Graph Slicing) + Stage 2 (Syntactic Disambiguation) only
python scripts/run_pact_cli.py examples/DepositCapsule.sol --static-only --print-slice

# Full 4-stage PACT triage with any OpenAI-compatible model endpoint
export OPENAI_API_KEY="your-api-key"
export OPENAI_API_BASE="https://api.openai.com/v1"   # optional custom endpoint
python scripts/run_pact_cli.py examples/DepositCapsule.sol --model gpt-4.1
```

### 3. Python Library API

```python
from pact import PACTTriagePipeline

code = open("examples/DepositCapsule.sol", encoding="utf-8").read()
pipe = PACTTriagePipeline(model="gpt-4.1")

# Static preprocessing only (Call-Graph Slicing + Syntactic Disambiguation)
prep = pipe.preprocess(code)
print(prep["slice_chars"], prep["syntactic_meta"])

# Full 4-stage audit (requires OPENAI_API_KEY or custom `llm_fn`)
result = pipe.audit(code)
print(result["labels"], result["findings"])
```

### 4. Hydrate SASC-193 Source Code from Upstream SASC

`data/sasc_gold_193.jsonl` stores the 193 cluster-unique benchmark entries (`addr`, `stratum`, `ht_weight`, `cluster`, `char_len`, `gold_labels`, `gold_findings`) keyed by 40-character lowercase Ethereum address without redistributing raw Solidity source code:

```bash
python scripts/hydrate_from_sasc.py --from-hf --out hydrated/sasc_193_with_source.jsonl
# Or from a local mirror of mwritescode/slither-audited-smart-contracts:
python scripts/hydrate_from_sasc.py --sasc-dir /path/to/sasc --out hydrated/sasc_193_with_source.jsonl
```

---

## Repository Layout

```text
PACT/
├── pact/                            # Core 4-stage PACT Python library
│   ├── parser.py                    # Offset-preserving Solidity lexer & inheritance graph
│   ├── slicer.py                    # Stage 1: Call-Graph Slicing
│   ├── router.py                    # Stage 2: Syntactic Disambiguation
│   ├── prompts.py                   # Stage 3: Predicate-Guided Semantic Audit prompts
│   ├── dominance.py                 # Stage 4: Transitive Guard Verification
│   ├── llm_client.py                # Provider-agnostic OpenAI-compatible client
│   ├── pipeline.py                  # End-to-end PACTTriagePipeline API
│   └── sasc_loader.py               # SASC-193 loader & HuggingFace SASC hydrator
├── scripts/
│   ├── run_pact_cli.py              # CLI for static-only or full 4-stage triage
│   ├── test_pact.py                 # Zero-dependency unit tests
│   ├── hydrate_from_sasc.py         # Join SASC-193 with upstream HuggingFace SASC
│   └── anonymize_cve_suite.py       # Line-preserving Solidity anonymizer
├── examples/
│   └── DepositCapsule.sol           # Motivating contract example
├── data/
│   └── sasc_gold_193.jsonl          # SASC-193 cluster-unique benchmark index (193 contracts)
├── pyproject.toml
├── requirements.txt
└── LICENSE
```

---

## License

Released under the **MIT License** ([`LICENSE`](LICENSE)). Upstream SASC source contracts are provided by [`mwritescode/slither-audited-smart-contracts`](https://huggingface.co/datasets/mwritescode/slither-audited-smart-contracts) (MIT License).
