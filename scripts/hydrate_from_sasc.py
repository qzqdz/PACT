#!/usr/bin/env python3
"""Hydrate SASC-193 (`data/sasc_gold_193.jsonl`) by joining Solidity source code from upstream SASC.

Upstream SASC repository:
    https://huggingface.co/datasets/mwritescode/slither-audited-smart-contracts

Examples:
    python scripts/hydrate_from_sasc.py --from-hf --out hydrated/sasc_193_with_source.jsonl
    python scripts/hydrate_from_sasc.py --sasc-dir /path/to/sasc --out hydrated/sasc_193_with_source.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pact.sasc_loader import hydrate_sources_from_sasc, load_sasc_gold_193


def main() -> None:
    parser = argparse.ArgumentParser(description="Join SASC-193 with upstream SASC Solidity source code.")
    parser.add_argument("--sasc-dir", type=str, default=None, help="Local directory containing SASC parquet shards.")
    parser.add_argument("--from-hf", action="store_true", help="Download upstream SASC raw shards from HuggingFace Hub.")
    parser.add_argument("--hf-cache-dir", type=str, default=None, help="Optional HuggingFace cache directory.")
    parser.add_argument("--data-dir", type=str, default=None, help="Override path to `data/` directory.")
    parser.add_argument("--out", type=str, required=True, help="Output `.jsonl` path.")
    args = parser.parse_args()

    if not args.sasc_dir and not args.from_hf:
        parser.error("Specify either --sasc-dir <local_path> or --from-hf.")

    records = load_sasc_gold_193(args.data_dir)
    src_map = hydrate_sources_from_sasc(
        [r["addr"] for r in records],
        sasc_dir=args.sasc_dir,
        download_from_hf=args.from_hf,
        hf_cache_dir=args.hf_cache_dir,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    matched = 0
    with open(out_path, "w", encoding="utf-8") as fout:
        for r in records:
            code = src_map.get(r["addr"].lower())
            if code is not None:
                matched += 1
            fout.write(json.dumps(dict(r, source_code=code), ensure_ascii=False) + "\n")
    print(f"[hydrate] SASC-193 matched={matched}/{len(records)} ({matched/len(records)*100:.2f}%) -> {out_path}")


if __name__ == "__main__":
    main()
