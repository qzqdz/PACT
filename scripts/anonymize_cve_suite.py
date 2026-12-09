#!/usr/bin/env python3
"""Build a strictly line-preserving anonymized Solidity benchmark from real_cve_nday_suite.jsonl.

Transformations applied to each contract:
  1. Strip all `//` and `/* ... */` comments (SPDX, Etherscan headers, URLs, NatSpec) while
     preserving exact newline offsets so ground-truth `vuln_lines` stay 100% invariant.
  2. Rename all `contract`, `abstract contract`, `interface`, `library` declarations to
     `Contract_01..Contract_K` and `event` declarations to `Event_01..Event_M`.
  3. Scrub recognizable protocol brand tokens and non-ABI string literals while keeping ABI
     function and modifier names intact for call-graph resolution.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SOLIDITY_RESERVED = {
    "address", "bool", "string", "bytes", "bytes32", "bytes4", "uint", "uint256", "uint128", "uint64",
    "uint32", "uint16", "uint8", "int", "int256", "int128", "mapping", "struct", "enum", "function",
    "modifier", "event", "contract", "interface", "library", "abstract", "is", "public", "external",
    "internal", "private", "view", "pure", "constant", "payable", "returns", "return", "require",
    "assert", "revert", "if", "else", "for", "while", "do", "break", "continue", "new", "delete",
    "emit", "using", "storage", "memory", "calldata", "virtual", "override", "immutable",
    "unchecked", "assembly", "pragma", "solidity", "true", "false", "wei", "ether", "seconds",
    "minutes", "hours", "days", "msg", "block", "tx", "now", "this", "super", "selfdestruct", "suicide",
    "transfer", "send", "call", "delegatecall", "callcode", "staticcall", "keccak256", "sha3", "abi",
}


def strip_comments_keep_lines(code: str) -> str:
    """Strip // and /* */ comments outside string literals while keeping exact line count."""
    out = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch in ('"', "'"):
            q = ch
            out.append(ch)
            i += 1
            while i < n:
                c2 = code[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    i += 1
                    out.append(code[i])
                elif c2 == q:
                    i += 1
                    break
                i += 1
        elif ch == "/" and i + 1 < n and code[i + 1] == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and code[i + 1] == "*":
            i += 2
            while i < n:
                if code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    i += 2
                    break
                if code[i] == "\n":
                    out.append("\n")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "\n".join(ln.rstrip() for ln in "".join(out).split("\n"))


def scrub_string_literals(code: str) -> str:
    """Replace human-readable brand/revert strings while preserving ABI signatures and newlines."""
    def _repl(m: re.Match) -> str:
        raw = m.group(0)
        inner = raw[1:-1]
        if "\n" in inner:
            return '"' + ("\n" * inner.count("\n")) + '"'
        if not inner:
            return raw
        if re.match(r"^[A-Za-z_]\w*\([A-Za-z0-9_,\[\]\s]*\)$", inner):
            return raw
        if len(inner) <= 2 and chr(92) not in inner:
            return '"' + ("X" * len(inner)) + '"'
        return '"STR"'

    return re.sub(r'(?<![A-Za-z0-9_])"(?:\\.|[^"\\])*"', _repl, code)


def anonymize_contract(rec: dict) -> dict:
    orig = rec["source"]
    s = strip_comments_keep_lines(orig)
    assert s.count("\n") == orig.count("\n"), f"Line mismatch after comment strip on {rec['id']}"

    rename_map = {}
    u_idx = 1
    for m in re.finditer(r"\b(?:abstract\s+contract|contract|interface|library)\s+([A-Za-z_]\w*)\b", s):
        nm = m.group(1)
        if nm not in rename_map and nm not in SOLIDITY_RESERVED:
            rename_map[nm] = f"Contract_{u_idx:02d}"
            u_idx += 1

    e_idx = 1
    for m in re.finditer(r"\bevent\s+([A-Za-z_]\w*)\b", s):
        nm = m.group(1)
        if nm not in rename_map and nm not in SOLIDITY_RESERVED:
            rename_map[nm] = f"Event_{e_idx:02d}"
            e_idx += 1

    brand_roots = (
        "bancor", "revest", "punk", "thedao", "lendf", "miso", "sushi", "rasputin",
        "cultreflect", "nfttrader", "aurora", "idxm", "whohas", "hexagon", "buyjay", "jay",
    )
    b_idx = 1
    for m in re.finditer(r"\b([A-Za-z_]\w*)\b", s):
        nm = m.group(1)
        low = nm.lower()
        if nm not in rename_map and nm not in SOLIDITY_RESERVED and any(br in low for br in brand_roots):
            rename_map[nm] = f"ident_{b_idx:02d}"
            b_idx += 1

    s = scrub_string_literals(s)
    assert s.count("\n") == orig.count("\n"), f"Line mismatch after string scrub on {rec['id']}"

    if rename_map:
        pat = re.compile(r"\b(" + "|".join(re.escape(k) for k in sorted(rename_map, key=len, reverse=True)) + r")\b")
        s = pat.sub(lambda m: rename_map[m.group(1)], s)

    assert s.count("\n") == orig.count("\n"), f"Final line mismatch on {rec['id']}"

    out_rec = dict(rec)
    out_rec["source"] = s
    out_rec["orig_char_len"] = len(orig)
    out_rec["char_len"] = len(s)
    out_rec["vuln_functions"] = [rename_map.get(fn, fn) for fn in rec["vuln_functions"]]
    out_rec["n_renamed_symbols"] = len(rename_map)
    return out_rec


def main() -> None:
    parser = argparse.ArgumentParser(description="Create line-preserving anonymized CVE-28 suite.")
    parser.add_argument("--input", type=str, default=str(ROOT / "data/real_cve_nday_suite.jsonl"))
    parser.add_argument("--output", type=str, default=str(ROOT / "data/cve28_dememorized_suite.jsonl"))
    args = parser.parse_args()

    in_path = Path(args.input)
    out_path = Path(args.output)
    suite = [json.loads(l) for l in in_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    out_lines = [json.dumps(anonymize_contract(r), ensure_ascii=False) for r in suite]
    out_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    print(f"Built {len(out_lines)} line-preserving anonymized contracts -> {out_path}")


if __name__ == "__main__":
    main()
