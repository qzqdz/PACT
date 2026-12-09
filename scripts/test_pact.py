#!/usr/bin/env python3
"""Self-contained unit test suite for PACT (zero API cost, zero external data required)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pact import (
    PACTTriagePipeline,
    load_sasc_gold_193,
    parse_findings,
    verify_transitive_guards,
)

SOL08_NARROW_CAST = """pragma solidity ^0.8.20;
contract Vault {
    uint112 public reserve;
    function update(uint256 x) external {
        reserve = uint112(x);
    }
}
"""

SOL08_CHECKED_MATH = """pragma solidity ^0.8.20;
contract SafeCounter {
    uint256 public count;
    function inc(uint256 x) external {
        count = count + x;
    }
}
"""


def main() -> None:
    # 1. Stage 1 + 2 + 4 on examples/DepositCapsule.sol
    capsule_code = (ROOT / "examples/DepositCapsule.sol").read_text(encoding="utf-8")
    pipe = PACTTriagePipeline()
    prep = pipe.preprocess(capsule_code)
    assert prep["syntactic_meta"]["n_1arg_native_transfer"] == 1
    assert prep["syntactic_meta"]["n_lowlevel_calls"] == 0

    candidates = [
        {"class": "access_control", "function": "init", "quote": "Owner = msg.sender;"},
        {"class": "access_control", "function": "deposit", "quote": "deposits[msg.sender] += msg.value;"},
        {"class": "access_control", "function": "withdraw", "quote": "msg.sender.transfer(amount);"},
        {"class": "unchecked_calls", "function": "withdraw", "quote": "msg.sender.transfer(amount);"},
    ]
    verified = verify_transitive_guards(capsule_code, candidates, prep["syntactic_meta"])
    assert len(verified) == 1 and verified[0]["class"] == "access_control" and verified[0]["function"] == "init"
    print("[PASS] DepositCapsule: kept unguarded init(), cleared guarded/payable/1-arg-transfer FPs.")

    # 2. Solidity >=0.8.0 checked math vs narrowing cast
    p_cast = pipe.preprocess(SOL08_NARROW_CAST)
    assert p_cast["syntactic_meta"]["is_08_plus"] and p_cast["syntactic_meta"]["has_narrowing_cast"]
    v_cast = verify_transitive_guards(
        SOL08_NARROW_CAST,
        [{"class": "arithmetic", "function": "update", "quote": "reserve = uint112(x);"}],
        p_cast["syntactic_meta"],
    )
    assert len(v_cast) == 1

    p_safe = pipe.preprocess(SOL08_CHECKED_MATH)
    assert p_safe["syntactic_meta"]["is_08_plus"] and not p_safe["syntactic_meta"]["has_narrowing_cast"]
    v_safe = verify_transitive_guards(
        SOL08_CHECKED_MATH,
        [{"class": "arithmetic", "function": "inc", "quote": "count = count + x;"}],
        p_safe["syntactic_meta"],
    )
    assert len(v_safe) == 0
    print("[PASS] Solidity >=0.8.0 soundness rules: retained narrowing cast, cleared checked full-width math.")

    # 3. End-to-end mock LLM pipeline check
    def mock_llm(_model: str, _prompt: str, _slice: str) -> dict:
        return {
            "ok": True,
            "text": '{"findings":[{"class":"access_control","function":"init","quote":"Owner = msg.sender;"},'
            '{"class":"access_control","function":"withdraw","quote":"msg.sender.transfer(amount);"}]}',
            "usage": {"prompt_tokens": 100},
        }

    res = PACTTriagePipeline(model="mock", llm_fn=mock_llm).audit(capsule_code)
    assert res["ok"] and res["labels"]["access_control"] is True and len(res["findings"]) == 1
    assert len(parse_findings(mock_llm("", "", "")["text"])) == 2
    print("[PASS] End-to-end PACTTriagePipeline verified with mock Stage 3 backend.")

    # 4. Optional SASC-193 benchmark index check (if bundled)
    gold_path = ROOT / "data/sasc_gold_193.jsonl"
    if gold_path.exists():
        gold = load_sasc_gold_193()
        assert len(gold) == 193
        assert len({r["addr"] for r in gold}) == 193
        assert len({r["cluster"] for r in gold}) == 193
        print("[PASS] Bundled SASC-193 benchmark index verified (193 unique contracts & clusters).")


if __name__ == "__main__":
    main()
