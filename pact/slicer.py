"""Stage 1: Call-Graph Slicing — Leaf-Anchored Bidirectional Reachable Slice Extraction."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

import numpy as np

from .parser import parse_hierarchy_and_functions
from .router import extract_syntactic_metadata

TRIVIAL_FUNCTIONS = {
    "approve",
    "increaseAllowance",
    "decreaseAllowance",
    "increaseApproval",
    "decreaseApproval",
    "balanceOf",
    "allowance",
    "totalSupply",
    "name",
    "symbol",
    "decimals",
    "supportsInterface",
}


def build_callgraph_slice(
    code: str,
    hops: int = 3,
    gamma: float = 0.65,
    alpha: float = 0.30,
    passthrough_chars: int = 5500,
    passthrough_funcs: int = 4,
    budget_ratio: float = 0.35,
    min_budget: int = 4500,
    max_budget: int = 13500,
) -> Tuple[str, Dict[str, object]]:
    """Run Stage 1 (Call-Graph Slicing) + Stage 2 (Syntactic Disambiguation header).

    Returns:
        (disambiguated_slice_payload, syntactic_meta_dict)
    """
    clean, _units, leaf_contracts, funcs, modifiers_raw, state_headers = parse_hierarchy_and_functions(code)
    syntactic_meta, header = extract_syntactic_metadata(clean, leaf_contracts)

    if len(code) <= passthrough_chars or (len(funcs) <= passthrough_funcs and len(code) <= max_budget):
        return header + "\n" + code, syntactic_meta

    name_to_idxs: Dict[str, List[int]] = {}
    for i, f in enumerate(funcs):
        name_to_idxs.setdefault(f["fname"], []).append(i)

    skip = np.zeros(len(funcs), dtype=bool)
    direct = np.zeros(len(funcs), dtype=float)

    for i, f in enumerate(funcs):
        if f["in_boiler"] or f["kw"] == "constructor" or f["fname"] == f["uname"]:
            skip[i] = True
            continue
        if re.search(r"\b(view|pure|constant)\b", f["hdr"]):
            skip[i] = True
            continue
        body = f["clean_body"]
        score_i = 1.0
        if f["in_leaf"]:
            score_i += 5.0
        if not re.search(r"\b(internal|private)\b", f["hdr"]):
            score_i += 3.5
        if re.search(r"\.(?:call|delegatecall|send)\b", body):
            score_i += 14.0
        if re.search(r"\b(?:selfdestruct|suicide)\s*\(", body):
            score_i += 14.0
        if re.search(r"\.transfer\s*\(", body):
            score_i += 6.0
        if re.search(
            r"\b[A-Za-z_]\w*\s*(?:\([^)]*\))?\s*\.\s*(?!push\b|pop\b|length\b|add\b|sub\b|mul\b|div\b|encode\w*\b)[A-Za-z_]\w*\s*\(",
            body,
        ):
            score_i += 7.0
        if re.search(r"(?<![=!<>])=(?!=)|\+=|-=|\*=|/=", body):
            score_i += 4.0
        if re.search(r"[\+\-\*]", body):
            score_i += 2.0
        if f["fname"] in TRIVIAL_FUNCTIONS and not re.search(r"\.(?:call|delegatecall|send)\b", body):
            score_i *= 0.15
        direct[i] = score_i

    callees: List[List[int]] = [[] for _ in funcs]
    callers: List[List[int]] = [[] for _ in funcs]
    for i, f in enumerate(funcs):
        if skip[i]:
            continue
        for cname in set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", f["clean_body"])):
            for j in name_to_idxs.get(cname, []):
                if j != i and not skip[j]:
                    callees[i].append(j)
                    callers[j].append(i)

    score = direct.copy()
    for _ in range(hops):
        nxt = score.copy()
        for i in range(len(funcs)):
            if skip[i]:
                continue
            if callees[i]:
                nxt[i] = max(nxt[i], direct[i] + gamma * max(score[j] for j in callees[i]))
            if callers[i]:
                nxt[i] = max(nxt[i], direct[i] + gamma * max(score[c] for c in callers[i]))
        score = nxt

    order = [i for i in range(len(funcs)) if not skip[i]]
    order.sort(key=lambda i: score[i] / (max(120, funcs[i]["char_len"]) ** alpha), reverse=True)

    budget = min(max_budget, max(min_budget, int(budget_ratio * len(code))))
    mod_text = "\n".join(m[3] for m in modifiers_raw[:12])
    hdr_block = "\n".join(state_headers[:4]) + ("\n// --- Modifiers ---\n" + mod_text if mod_text else "")
    rem_budget = max(2500, budget - len(hdr_block))

    chosen: List[int] = []
    used_c = 0
    for idx in order:
        if used_c + funcs[idx]["char_len"] <= rem_budget or len(chosen) < 3:
            chosen.append(idx)
            used_c += funcs[idx]["char_len"]
        if used_c >= rem_budget:
            break

    chosen.sort(key=lambda i: funcs[i]["abs_start"])
    slice_funcs_txt = "\n\n".join(
        f"// [Contract: {funcs[i]['uname']}]\n{funcs[i]['raw_span']}" for i in chosen
    )
    payload = f"{header}\n{hdr_block}\n\n// --- Selected Call-Graph Slice ---\n{slice_funcs_txt}"
    return payload, syntactic_meta


def strip_disambiguation_header(slice_with_header: str) -> str:
    """Remove the Stage 2 syntactic disambiguation header to obtain a pure Stage 1 slice."""
    lines = slice_with_header.splitlines()
    idx = 0
    while idx < len(lines) and (
        lines[idx].startswith("// [PACT")
        or lines[idx].startswith("// Pragma:")
        or lines[idx].startswith("// LowLevel")
        or lines[idx].startswith("// Deployed Leaf")
        or lines[idx].strip() == ""
    ):
        idx += 1
    return "\n".join(lines[idx:])


def build_naive_slice(code: str) -> str:
    """Head-Tail baseline truncation keeping header + tail region (~42% chars)."""
    if len(code) <= 5500:
        return code
    m = re.search(r"\bfunction\s+[A-Za-z0-9_]*\s*\(", code)
    hdr = code[: min(2500, m.start())] if m else code[:2000]
    rem_cap = max(2500, int(0.42 * len(code)) - len(hdr))
    body_start = m.start() if m else 2000
    tail_slice = code[max(body_start, len(code) - rem_cap) :]
    return hdr + "\n// ... [truncated] ...\n" + tail_slice


# Backward-compatible aliases
build_escs_slice_and_atpr = build_callgraph_slice
strip_atpr_banner = strip_disambiguation_header
