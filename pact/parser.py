"""Compiler-agnostic Solidity offset-preserving lexer and inheritance parser."""

from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

STD_BOILERPLATE_RE = re.compile(
    r"^(SafeMath\w*|Address\w*|Strings|Context|ERC165\w*|IERC\w*|ECDSA|Math|SignedMath|SafeERC20)$"
)


def strip_keep_offsets(code: str) -> str:
    """Replace comments and string literals with spaces while preserving line breaks and offsets."""
    def _repl(match: re.Match) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in match.group(0))

    cleaned = re.sub(r"/\*.*?\*/", _repl, code, flags=re.DOTALL)
    cleaned = re.sub(r"//[^\n]*", _repl, cleaned)
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', _repl, cleaned)
    cleaned = re.sub(r"'(?:\\.|[^'\\])*'", _repl, cleaned)
    return cleaned


def strip_comments_preserve_lines(code: str) -> str:
    """Strip single- and multi-line comments while keeping exact 1-based line numbers intact."""
    def _repl(match: re.Match) -> str:
        token = match.group(0)
        if token.startswith("//"):
            return ""
        if token.startswith("/*"):
            return "\n" * token.count("\n")
        return token

    pattern = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\n]*'
    return re.sub(pattern, _repl, code, flags=re.DOTALL)


def parse_hierarchy_and_functions(
    code: str,
) -> Tuple[str, Dict[str, dict], Set[str], List[dict], List[tuple], List[str]]:
    """Parse contract/library/interface units, leaf contracts, modifiers, and functions.

    Returns:
        (clean_code, units, leaf_contracts, funcs, modifiers_raw, state_headers)
    """
    clean = strip_keep_offsets(code)
    unit_pat = re.compile(
        r"(?:^|[\n;\}])\s*(?:abstract\s+)?(contract|library|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:is\s+([^{]+))?\{",
        re.MULTILINE,
    )
    units: Dict[str, dict] = {}
    all_parents: Set[str] = set()
    for um in unit_pat.finditer(clean):
        ukind, uname, parents = um.group(1), um.group(2), (um.group(3) or "")
        us = um.end() - 1
        depth, idx, n = 0, us, len(clean)
        while idx < n:
            if clean[idx] == "{":
                depth += 1
            elif clean[idx] == "}":
                depth -= 1
                if depth == 0:
                    break
            idx += 1
        plist = [p.strip().split("(")[0].strip() for p in parents.split(",") if p.strip()]
        if ukind == "contract":
            all_parents.update(plist)
        units[uname] = {
            "kind": ukind,
            "name": uname,
            "parents": plist,
            "start": um.start(),
            "body_start": us,
            "end": idx + 1,
            "clean_body": clean[us : idx + 1],
            "raw_body": code[us : idx + 1],
        }

    leaf_contracts = {
        u for u, info in units.items() if info["kind"] == "contract" and u not in all_parents
    }
    if not leaf_contracts:
        leaf_contracts = {u for u, info in units.items() if info["kind"] == "contract"}

    funcs: List[dict] = []
    modifiers_raw: List[tuple] = []
    state_headers: List[str] = []

    mod_pat = re.compile(
        r"\bmodifier\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*\{", re.MULTILINE
    )
    func_pat = re.compile(
        r"\b(function|constructor|receive|fallback)\s*([A-Za-z_][A-Za-z0-9_]*)?\s*\(([^)]*)\)\s*([^{;]*)\{",
        re.MULTILINE,
    )

    for uname, info in units.items():
        if info["kind"] == "interface":
            continue
        cb = info["clean_body"]
        rb = info["raw_body"]
        off0 = info["body_start"]
        occupied: List[Tuple[int, int]] = []

        for mm in mod_pat.finditer(cb):
            mname = mm.group(1)
            ms = mm.end() - 1
            depth, idx = 0, ms
            while idx < len(cb):
                if cb[idx] == "{":
                    depth += 1
                elif cb[idx] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                idx += 1
            occupied.append((mm.start(), idx + 1))
            modifiers_raw.append((uname, mname, cb[ms : idx + 1], rb[mm.start() : idx + 1]))

        for fm in func_pat.finditer(cb):
            kw = fm.group(1)
            fname = fm.group(2) or kw
            params, hdr = fm.group(3), fm.group(4)
            fs = fm.start()
            bs = fm.end() - 1
            depth, idx = 0, bs
            while idx < len(cb):
                if cb[idx] == "{":
                    depth += 1
                elif cb[idx] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                idx += 1
            fe = idx + 1
            occupied.append((fs, fe))
            in_boiler = (info["kind"] == "library") or bool(STD_BOILERPLATE_RE.match(uname))
            funcs.append(
                {
                    "uname": uname,
                    "kw": kw,
                    "fname": fname,
                    "params": params,
                    "hdr": hdr,
                    "clean_body": cb[bs:fe],
                    "raw_span": rb[fs:fe],
                    "abs_start": off0 + fs,
                    "abs_end": off0 + fe,
                    "char_len": fe - fs,
                    "in_boiler": in_boiler,
                    "in_leaf": uname in leaf_contracts,
                }
            )

        if not STD_BOILERPLATE_RE.match(uname) and info["kind"] == "contract":
            occupied.sort()
            chunks = []
            prev = 1
            for start, end in occupied:
                if start > prev:
                    chunks.append(rb[prev:start])
                prev = max(prev, end)
            if prev < len(rb) - 1:
                chunks.append(rb[prev : len(rb) - 1])
            st_txt = re.sub(r"\n\s*\n+", "\n", "\n".join(chunks)).strip()
            par_str = f" is {', '.join(info['parents'])}" if info["parents"] else ""
            state_headers.append(
                f"contract {uname}{par_str} {{\n{st_txt[:1200]}\n  // ... functions below ...\n}}"
            )

    return clean, units, leaf_contracts, funcs, modifiers_raw, state_headers
