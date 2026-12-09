#!/usr/bin/env python3
"""Run PACT (static slicing + syntactic disambiguation, or full 4-stage LLM triage) on a Solidity file."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pact import PACTTriagePipeline


def main() -> None:
    parser = argparse.ArgumentParser(description="Run PACT vulnerability triage on a Solidity (.sol) file.")
    parser.add_argument("sol_file", type=str, help="Path to Solidity source file.")
    parser.add_argument(
        "--static-only",
        action="store_true",
        help="Run only deterministic Stage 1 (Call-Graph Slicing) + Stage 2 (Syntactic Disambiguation).",
    )
    parser.add_argument("--model", type=str, default="gpt-4.1", help="OpenAI-compatible model name for Stage 3 audit.")
    parser.add_argument("--api-base", type=str, default=None, help="Optional OpenAI-compatible base URL.")
    parser.add_argument(
        "--no-guard-verif",
        "--no-dominance",
        dest="no_guard_verif",
        action="store_true",
        help="Disable Stage 4 Transitive Guard Verification.",
    )
    parser.add_argument("--print-slice", action="store_true", help="Print the full PACT-sliced payload to stdout.")
    args = parser.parse_args()

    code = Path(args.sol_file).read_text(encoding="utf-8")
    pipe = PACTTriagePipeline(
        model=args.model,
        api_base=args.api_base,
        enable_guard_verification=not args.no_guard_verif,
    )

    if args.static_only:
        res = pipe.preprocess(code)
        summary = {k: v for k, v in res.items() if k != "slice"}
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        if args.print_slice:
            print("\n" + "=" * 72 + "\n" + res["slice"])
    else:
        res = pipe.audit(code)
        print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
