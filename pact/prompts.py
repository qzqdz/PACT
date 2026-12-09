"""Stage 3: Invariant-Schema Vulnerability Audit Prompts and Structured Output Parser."""

from __future__ import annotations

import json
import re
from typing import Dict, List

CLASSES: List[str] = ["access_control", "reentrancy", "arithmetic", "unchecked_calls"]

COARSE_BUNDLED_PROMPT = """You are a senior smart-contract security auditor. Audit the Solidity source below for these 4 vulnerability classes:
- access_control: missing/broken authorization on state-changing or privileged functions (owner, mint, withdraw, selfdestruct) with NO effective guard.
- reentrancy: external call before state update with NO reentrancy guard / checks-effects-interactions.
- arithmetic: integer overflow/underflow or unsafe math with NO SafeMath / >=0.8 protection absent.
- unchecked_calls: low-level call/send/transfer/delegatecall whose return value is ignored.

Reply ONLY compact JSON, no prose:
{"findings":[{"class":"reentrancy","function":"withdraw","verdict":"live"}]}"""

PACT_ATOMIC_PROMPT = """You are a precision smart-contract security auditor operating on a PACT call-graph slice with pre-computed AST routing metadata.

Evaluate each atomic vulnerability predicate independently on the DEPLOYED contract(s) (ignore interfaces/libraries):
1. [access_control] An external/public function mutates privileged contract state (owner/admin/config, mismatched constructor name, unguarded initialize, selfdestruct, delegatecall, arbitrary mint/burn/fund drain, or transferFrom without allowance check) AND lacks any authorization modifier or `msg.sender == role` check.
   - Do NOT flag normal user operations on their own `[msg.sender]` balances/allowances, payable deposits, two-step `confirmOwner`, or hardcoded dividend schemes.
2. [reentrancy] An external `.call` / `.call.value` / untrusted callback executes BEFORE updating the guarding balance/state variable, without a reentrancy lock, allowing recursive extraction. (Built-in 2300-gas `.transfer`/`.send` cannot re-enter.)
3. [arithmetic] User-controlled `+`, `-`, `*` in Solidity `< 0.8.0` can overflow/underflow with consequential state/balance corruption and lacks `SafeMath` or bounds `require`. (Never flag `>= 0.8.0` outside `unchecked`, constant math, or benign rounding.)
4. [unchecked_calls] A low-level `.call`, `.call.value`, `.send`, or `.delegatecall` ignores its boolean return value (no `require`/`if`/`assert`). (Never flag 1-arg `address.transfer` or typed 2-arg `IERC20.transfer`.)

For EVERY positive finding, output exact `class`, exact `function` name, and a verbatim `quote` copied from the code. Omit safe/absent classes.

Reply ONLY valid JSON:
{"findings":[{"class":"access_control","function":"initWallet","quote":"function initWallet(address _owner) public { owner = _owner; }"}]}"""

CONTROLLED_ATOMIC_PROMPT = """You are a precision smart-contract security auditor.

Evaluate each atomic vulnerability predicate independently on the DEPLOYED contract(s) (ignore interfaces/libraries):
1. [access_control] An external/public function mutates privileged contract state (owner/admin/config, mismatched constructor name, unguarded initialize, selfdestruct, delegatecall, arbitrary mint/burn/fund drain, or transferFrom without valid allowance check) AND lacks any authorization modifier or `msg.sender == role` check.
   - Do NOT flag normal user operations on their own `[msg.sender]` balances/allowances, payable deposits, two-step `confirmOwner`, or hardcoded dividend schemes.
2. [reentrancy] An external `.call` / `.call.value` / untrusted callback executes BEFORE updating the guarding balance/state variable, without a reentrancy lock, allowing recursive extraction. (Built-in 2300-gas `.transfer`/`.send` cannot re-enter.)
3. [arithmetic] User-controlled `+`, `-`, `*` in Solidity `< 0.8.0` can overflow/underflow with consequential state/balance corruption and lacks `SafeMath` or bounds `require`. (Never flag `>= 0.8.0` outside `unchecked`, constant math, or benign rounding.)
4. [unchecked_calls] A low-level `.call`, `.call.value`, `.send`, or `.delegatecall` ignores its boolean return value (no `require`/`if`/`assert`). (Never flag 1-arg `address.transfer` or typed 2-arg `IERC20.transfer`.)

For EVERY positive finding, output exact `class`, exact `function` name, and a verbatim `quote` copied from the code. Omit safe/absent classes.

Reply ONLY valid JSON:
{"findings":[{"class":"access_control","function":"initWallet","quote":"function initWallet(address _owner) public { owner = _owner; }"}]}"""


def parse_findings(txt: str) -> List[dict]:
    """Parse structured `{class, function, quote}` findings from LLM JSON output."""
    if not txt:
        return []
    clean = re.sub(r"^```(?:json)?\s*|\s*```$", "", txt.strip(), flags=re.MULTILINE)
    m = re.search(r"\{.*\}", clean, re.DOTALL)
    if not m:
        return []
    try:
        obj = json.loads(m.group(0))
        fds = obj.get("findings") or []
        out: List[dict] = []
        for f in fds:
            if not isinstance(f, dict):
                continue
            verdict = f.get("verdict", "live")
            if verdict and verdict != "live":
                continue
            cls = (f.get("class") or "").strip().replace("-", "_")
            if cls == "unchecked_low_level_calls":
                cls = "unchecked_calls"
            if cls in CLASSES:
                out.append(
                    {
                        "class": cls,
                        "function": (f.get("function") or "").strip(),
                        "quote": (f.get("quote") or "").strip(),
                    }
                )
        return out
    except Exception:
        return []


def to_bool_dict(findings: List[dict]) -> Dict[str, bool]:
    """Project function-level findings into a 4-class binary contract dictionary."""
    return {c: any(x["class"] == c for x in findings) for c in CLASSES}
