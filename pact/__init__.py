"""PACT: Predicate-Anchored Vulnerability Triage for Smart Contracts.

Core modules:
  - parser: Offset-preserving Solidity comment/string masker and inheritance graph builder.
  - slicer: Stage 1 (Call-Graph Slicing) leaf-anchored bidirectional call-graph slicing.
  - router: Stage 2 (Syntactic Disambiguation) call-arity & pragma cues + soundness rules.
  - prompts: Stage 3 (Predicate-Guided Semantic Audit) invariant-schema prompts & JSON parser.
  - dominance: Stage 4 (Transitive Guard Verification) full-tree guard closure verifier.
  - pipeline: End-to-end static-only or 4-stage static + LLM triage interface.
  - sasc_loader: SASC-193 benchmark loader & upstream HuggingFace SASC source hydrator.
"""

from .dominance import verify_pact_findings_sacd, verify_transitive_guards
from .parser import (
    parse_hierarchy_and_functions,
    strip_comments_preserve_lines,
    strip_keep_offsets,
)
from .pipeline import PACTTriagePipeline
from .prompts import (
    CLASSES,
    COARSE_BUNDLED_PROMPT,
    CONTROLLED_ATOMIC_PROMPT,
    PACT_ATOMIC_PROMPT,
    parse_findings,
    to_bool_dict,
)
from .router import (
    extract_atpr_metadata,
    extract_syntactic_metadata,
    verify_atpr_only_no_sacd,
    verify_syntactic_rules,
)
from .sasc_loader import (
    DEFAULT_DATA_DIR,
    SASC_HF_REPO,
    hydrate_sources_from_sasc,
    load_sasc_gold_193,
    normalize_addr,
)
from .slicer import (
    build_callgraph_slice,
    build_escs_slice_and_atpr,
    build_naive_slice,
    strip_disambiguation_header,
)

__all__ = [
    "CLASSES",
    "COARSE_BUNDLED_PROMPT",
    "CONTROLLED_ATOMIC_PROMPT",
    "DEFAULT_DATA_DIR",
    "PACTTriagePipeline",
    "PACT_ATOMIC_PROMPT",
    "SASC_HF_REPO",
    "build_callgraph_slice",
    "build_escs_slice_and_atpr",
    "build_naive_slice",
    "extract_atpr_metadata",
    "extract_syntactic_metadata",
    "hydrate_sources_from_sasc",
    "load_sasc_gold_193",
    "normalize_addr",
    "parse_findings",
    "parse_hierarchy_and_functions",
    "strip_comments_preserve_lines",
    "strip_disambiguation_header",
    "strip_keep_offsets",
    "to_bool_dict",
    "verify_atpr_only_no_sacd",
    "verify_pact_findings_sacd",
    "verify_syntactic_rules",
    "verify_transitive_guards",
]
