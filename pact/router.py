"""Stage 2: Syntactic Disambiguation — Call-Arity/Pragma Cues and Post-Audit Soundness Rules."""

from __future__ import annotations

import re
from typing import Dict, List, Set

from .parser import parse_hierarchy_and_functions

NARROWING_CAST_RE = re.compile(
    r"\b(?:u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248))\s*\("
)


def _count_top_level_args(arg_str: str) -> int:
    """Count top-level call arguments while ignoring commas inside nested delimiters."""
    s = arg_str.strip()
    if not s:
        return 0
    depth = 0
    commas = 0
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            commas += 1
    return commas + 1


def extract_syntactic_metadata(clean_code: str, leaf_contracts: Set[str]) -> tuple[Dict[str, object], str]:
    """Extract compiler pragma bounds, call-site arities, and narrowing/assembly cues."""
    pragmas = re.findall(r"pragma\s+solidity\s+([^;]+);", clean_code)
    is_08_plus = bool(pragmas) and all(
        ("0.8" in p or ">=0.8" in p or "^0.8" in p)
        and not any(v in p for v in ("0.4", "0.5", "0.6", "0.7"))
        for p in pragmas
    )
    has_unchecked_block = bool(re.search(r"\bunchecked\s*\{", clean_code))
    has_narrowing_cast = bool(NARROWING_CAST_RE.search(clean_code))
    has_inline_assembly = bool(re.search(r"\bassembly\s*(?:\([^)]*\))?\s*\{", clean_code))
    uses_safemath = bool(re.search(r"\busing\s+SafeMath\b", clean_code))

    lowlevel_sites = re.findall(r"\.(?:call|delegatecall|send|staticcall|callcode)\b", clean_code)
    transfers = re.findall(r"\.transfer\s*\(([^;{}]{1,160})\)", clean_code)
    arities = [_count_top_level_args(a) for a in transfers]
    n_1arg_transfer = sum(1 for k in arities if k == 1)
    n_2arg_transfer = sum(1 for k in arities if k >= 2)

    meta: Dict[str, object] = {
        "pragmas": pragmas[:3],
        "is_08_plus": is_08_plus,
        "has_unchecked_block": has_unchecked_block,
        "has_narrowing_cast": has_narrowing_cast,
        "has_inline_assembly": has_inline_assembly,
        "uses_safemath": uses_safemath,
        "n_lowlevel_calls": len(lowlevel_sites),
        "n_1arg_native_transfer": n_1arg_transfer,
        "n_2arg_erc20_transfer": n_2arg_transfer,
    }

    header = (
        f"// [PACT SYNTACTIC DISAMBIGUATION HEADER]\n"
        f"// Pragma: {', '.join(pragmas[:2]) or 'unspecified'} | Solidity>=0.8: {is_08_plus} "
        f"| UncheckedBlock: {has_unchecked_block} | SafeMath: {uses_safemath}\n"
        f"// LowLevel(.call/.send/.delegatecall/.staticcall/.callcode) count: {len(lowlevel_sites)} | "
        f"1-arg Native auto-reverting .transfer(): {n_1arg_transfer} (IGNORE for ULC/Reentrancy) | "
        f"2-arg ERC20 .transfer(to,amt): {n_2arg_transfer} (IGNORE for ULC)\n"
        f"// Deployed Leaf Contract(s): {', '.join(sorted(leaf_contracts))}\n"
    )
    return meta, header


def verify_syntactic_rules(code: str, raw_findings: List[dict], syntactic_meta: dict) -> List[dict]:
    """Apply deterministic AST soundness rules (Pi_AST) and span grounding without guard verification."""
    _, _, _, funcs, _, _ = parse_hierarchy_and_functions(code)
    code_norm = re.sub(r"\s+", " ", code)
    by_name: Dict[str, List[dict]] = {}
    for f in funcs:
        by_name.setdefault(f["fname"], []).append(f)

    kept: List[dict] = []
    for fd in raw_findings:
        cls = fd["class"]
        fn = (fd.get("function") or "").split("(")[0].split(".")[-1].strip()
        qt = re.sub(r"\s+", " ", fd.get("quote", "")).strip()

        if qt and qt not in code_norm and (len(qt) < 14 or qt[:24] not in code_norm):
            if not (fn and fn in by_name):
                continue

        if cls == "arithmetic" and syntactic_meta.get("is_08_plus"):
            if not (
                syntactic_meta.get("has_unchecked_block")
                or syntactic_meta.get("has_narrowing_cast")
                or syntactic_meta.get("has_inline_assembly")
            ):
                continue
        if cls == "unchecked_calls":
            if syntactic_meta.get("n_lowlevel_calls", 0) == 0:
                continue
            if qt and ".transfer(" in qt and not re.search(r"\.(?:call|send|delegatecall|staticcall|callcode)\b", qt):
                continue
        if cls == "reentrancy":
            if qt and re.search(r"\.(?:transfer|send)\s*\(", qt) and not re.search(r"\.call\b", qt):
                if syntactic_meta.get("n_lowlevel_calls", 0) == 0:
                    continue

        kept.append(dict(fd, function=fn))
    return kept


# Backward-compatible aliases
extract_atpr_metadata = extract_syntactic_metadata
verify_atpr_only_no_sacd = verify_syntactic_rules
