"""High-level end-to-end PACT triage pipeline (static-only or full 4-stage LLM triage)."""

from __future__ import annotations

import time
from typing import Callable, Optional

from .dominance import verify_transitive_guards
from .llm_client import call_chat_completion
from .prompts import PACT_ATOMIC_PROMPT, parse_findings, to_bool_dict
from .router import verify_syntactic_rules
from .slicer import build_callgraph_slice


class PACTTriagePipeline:
    """Predicate-Anchored Vulnerability Triage (PACT) pipeline.

    Example (static-only preprocessing):
        pipe = PACTTriagePipeline()
        prep = pipe.preprocess(solidity_source)

    Example (full 4-stage audit with any OpenAI-compatible LLM):
        pipe = PACTTriagePipeline(model="gpt-4.1")
        result = pipe.audit(solidity_source)
    """

    def __init__(
        self,
        model: str = "gpt-4.1",
        api_key: Optional[str] = None,
        api_base: Optional[str] = None,
        enable_guard_verification: bool = True,
        enable_dominance: Optional[bool] = None,
        llm_fn: Optional[Callable[[str, str, str], dict]] = None,
    ) -> None:
        self.model = model
        self.api_key = api_key
        self.api_base = api_base
        self.enable_guard_verification = (
            enable_dominance if enable_dominance is not None else enable_guard_verification
        )
        self.llm_fn = llm_fn

    def preprocess(self, code: str) -> dict:
        """Run deterministic Stage 1 (Call-Graph Slicing) + Stage 2 (Syntactic Disambiguation)."""
        t0 = time.perf_counter()
        sliced_payload, syntactic_meta = build_callgraph_slice(code)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "slice": sliced_payload,
            "syntactic_meta": syntactic_meta,
            "raw_chars": len(code),
            "slice_chars": len(sliced_payload),
            "compression_ratio": (len(sliced_payload) / len(code)) if code else 1.0,
            "preprocess_ms": round(elapsed_ms, 3),
        }

    def verify(self, code: str, raw_findings: list, syntactic_meta: dict) -> dict:
        """Run Stage 4 (Transitive Guard Verification) or Stage 2 syntactic soundness filtering only."""
        t0 = time.perf_counter()
        if self.enable_guard_verification:
            verified = verify_transitive_guards(code, raw_findings, syntactic_meta)
        else:
            verified = verify_syntactic_rules(code, raw_findings, syntactic_meta)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "findings": verified,
            "labels": to_bool_dict(verified),
            "verify_ms": round(elapsed_ms, 3),
        }

    def audit(self, code: str) -> dict:
        """Execute all four PACT stages on a Solidity source string."""
        prep = self.preprocess(code)
        if self.llm_fn is not None:
            resp = self.llm_fn(self.model, PACT_ATOMIC_PROMPT, prep["slice"])
        else:
            resp = call_chat_completion(
                model=self.model,
                prompt=PACT_ATOMIC_PROMPT,
                code_payload=prep["slice"],
                api_key=self.api_key,
                api_base=self.api_base,
            )
        raw_findings = parse_findings(resp.get("text", "")) if resp.get("ok") else []
        ver = self.verify(code, raw_findings, prep["syntactic_meta"])
        return {
            "ok": bool(resp.get("ok")),
            "model": self.model,
            "labels": ver["labels"],
            "findings": ver["findings"],
            "raw_findings": raw_findings,
            "syntactic_meta": prep["syntactic_meta"],
            "raw_chars": prep["raw_chars"],
            "slice_chars": prep["slice_chars"],
            "static_ms": round(prep["preprocess_ms"] + ver["verify_ms"], 3),
            "usage": resp.get("usage", {}),
        }
