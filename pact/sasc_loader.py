"""SASC-193 benchmark loader and upstream HuggingFace SASC source hydrator.

Upstream dataset:
    mwritescode/slither-audited-smart-contracts (Rossini et al., 2022, MIT License)
    Raw shards: data/raw/contracts0.parquet .. data/raw/contracts8.parquet

`data/sasc_gold_193.jsonl` stores zero redistributed Solidity source code and joins
100% deterministically onto upstream SASC via the canonical 40-char lowercase `addr`.
"""

from __future__ import annotations

import glob
import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

SASC_HF_REPO = "mwritescode/slither-audited-smart-contracts"
SASC_RAW_SHARDS = [f"data/raw/contracts{i}.parquet" for i in range(9)]
DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def normalize_addr(addr: str) -> str:
    """Canonicalize an Ethereum contract address to 40-char lowercase hex without `0x`."""
    s = str(addr).strip().lower()
    return s[2:] if s.startswith("0x") else s


def load_sasc_gold_193(data_dir: Optional[Path | str] = None) -> List[dict]:
    """Load the 193 strictly cluster-unique, panel-certified SASC-193 benchmark records."""
    base = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
    with open(base / "sasc_gold_193.jsonl", "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _resolve_local_sasc_shards(sasc_dir: Path) -> List[Path]:
    raw = sorted(Path(p) for p in glob.glob(str(sasc_dir / "data/raw/contracts*.parquet")))
    raw_flat = sorted(Path(p) for p in glob.glob(str(sasc_dir / "contracts*.parquet")))
    big = sorted(Path(p) for p in glob.glob(str(sasc_dir / "big-multilabel/*/*.parquet")))
    shards = raw or raw_flat
    if big:
        shards = shards + [p for p in big if p not in shards]
    return shards


def download_sasc_raw_shards(
    cache_dir: Optional[Path | str] = None,
    repo_id: str = SASC_HF_REPO,
) -> List[Path]:
    """Download the 9 upstream SASC raw parquet shards from HuggingFace Hub."""
    try:
        from huggingface_hub import hf_hub_download
    except ImportError as exc:
        raise ImportError(
            "Install `huggingface_hub` (`pip install huggingface_hub`) to download upstream SASC shards, "
            "or pass `--sasc-dir` pointing to a local clone of mwritescode/slither-audited-smart-contracts."
        ) from exc

    return [
        Path(
            hf_hub_download(
                repo_id=repo_id,
                filename=rel,
                repo_type="dataset",
                cache_dir=str(cache_dir) if cache_dir else None,
            )
        )
        for rel in SASC_RAW_SHARDS
    ]


def hydrate_sources_from_sasc(
    target_addrs: Iterable[str],
    sasc_dir: Optional[Path | str] = None,
    download_from_hf: bool = False,
    hf_cache_dir: Optional[Path | str] = None,
) -> Dict[str, str]:
    """Join upstream SASC Solidity `source_code` for a target set of canonical `addr` keys."""
    needed: Set[str] = {normalize_addr(a) for a in target_addrs}
    if not needed:
        return {}

    import pandas as pd
    import pyarrow.parquet as pq

    if sasc_dir is not None:
        shards = _resolve_local_sasc_shards(Path(sasc_dir))
        if not shards:
            raise FileNotFoundError(
                f"No SASC parquet shards found under {sasc_dir}. Expected "
                "`data/raw/contracts*.parquet` or `big-multilabel/*/*.parquet`."
            )
    elif download_from_hf:
        shards = download_sasc_raw_shards(cache_dir=hf_cache_dir)
    else:
        raise ValueError("Provide either `sasc_dir` or `download_from_hf=True`.")

    code_map: Dict[str, str] = {}
    for shard in shards:
        if len(code_map) == len(needed):
            break
        col_names = set(pq.read_schema(shard).names)
        addr_col = "contracts" if "contracts" in col_names else ("address" if "address" in col_names else None)
        src_col = "source_code" if "source_code" in col_names else None
        if not addr_col or not src_col:
            continue

        df = pd.read_parquet(shard, columns=[addr_col, src_col])
        addrs = df[addr_col].astype(str).str.lower().str.replace("^0x", "", regex=True)
        mask = addrs.isin(needed)
        if mask.any():
            for a, s in zip(addrs[mask], df.loc[mask, src_col]):
                if a not in code_map and isinstance(s, str):
                    code_map[a] = s
    return code_map
