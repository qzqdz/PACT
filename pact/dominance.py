"""Stage 4: Transitive Guard Verification over the Unpruned Contract Tree."""

from __future__ import annotations

import re
from typing import Dict, List

from .parser import parse_hierarchy_and_functions


def verify_transitive_guards(code: str, raw_findings: List[dict], syntactic_meta: dict) -> List[dict]:
    """Verify candidate findings via AST soundness rules, span grounding, and Transitive Guard Verification.

    Evaluates visibility, role-guard closures, and caller-isolated/allowance checks exclusively
    over the transitive internal call closure G*(f*) of each AC finding on the unpruned tree,
    followed by same-function ULC/AC overlap resolution.
    """
    _clean, _units, _leaf_contracts, funcs, modifiers_raw, _ = parse_hierarchy_and_functions(code)
    code_norm = re.sub(r"\s+", " ", code)

    auth_mods = set()
    for _uname, mname, mbody_clean, _ in modifiers_raw:
        if re.match(
            r"^(initializer|onlyInitializing|nonReentrant|noReentrancy|whenNotPaused|whenPaused|validAddress|onlyPayloadSize)$",
            mname,
            re.I,
        ):
            continue
        if re.search(
            r"\b(msg\.sender|_msgSender|owner|admin|role|auth|operator|controller|governance|pendingOwner|newOwner)\b",
            mbody_clean,
            re.I,
        ) or re.match(r"^(only|auth|isOwner|isAdmin|restricted|hasRole|fromOwner)", mname, re.I):
            auth_mods.add(mname)

    by_name: Dict[str, List[dict]] = {}
    for f in funcs:
        by_name.setdefault(f["fname"], []).append(f)

    def is_target_func_guarded(fn_name: str) -> bool:
        """Return True when `fn_name` is protected by visibility, role-guard, or caller-isolated closure."""
        if not fn_name or fn_name not in by_name:
            return False

        cands = (
            [f for f in by_name[fn_name] if f["in_leaf"]]
            or [f for f in by_name[fn_name] if not f["in_boiler"]]
            or by_name[fn_name]
        )
        target_f = cands[-1]

        # 1. Non-external-mutable entrypoint
        if target_f["kw"] == "constructor" or target_f["fname"] == target_f["uname"]:
            return True
        if re.search(r"\b(internal|private|view|pure|constant)\b", target_f["hdr"]):
            return True

        # 2. Transitive internal call closure G*(f*)
        closure = [target_f]
        queue = [target_f]
        seen_ids = {id(target_f)}
        while queue:
            cur = queue.pop(0)
            for cname in set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", cur["clean_body"] + " " + cur["hdr"])):
                for callee in by_name.get(cname, []):
                    if id(callee) not in seen_ids and not callee["in_boiler"]:
                        seen_ids.add(id(callee))
                        closure.append(callee)
                        queue.append(callee)

        full_hdr = " ".join(x["hdr"] for x in closure)
        full_body = "\n".join(x["clean_body"] for x in closure)

        # 3. Authorization guard closure
        hdr_words = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", full_hdr))
        if (hdr_words & auth_mods) or re.search(
            r"\b(only[A-Z_]\w*|auth\w*|isOwner|isAdmin|restricted|hasRole)\b", full_hdr
        ):
            return True

        if re.search(
            r"(?:require|assert|if)\s*\([^;{]*(?:\b(?:msg\.sender|_msgSender\s*\(\))\s*==\s*(?!address\s*\(\s*0\s*\)|0x0\b)[A-Za-z0-9_.\[\]()]+|"
            r"(?!address\s*\(\s*0\s*\)|0x0\b)[A-Za-z0-9_.\[\]()]+\s*==\s*\b(?:msg\.sender|_msgSender\s*\(\))\b)|"
            r"\b(?:_checkOwner|_checkRole|hasRole|isAuthorized|isAdmin|isOwner|onlyOwner)\s*\(|"
            r"(?:require|assert|if)\s*\([^;{]*\b(?:whitelist|authorized|admins|owners|signers|operators|minters|controllers|governance|roles)\s*\[[^\]]*(?:msg\.sender|_msgSender)",
            full_body,
        ):
            return True

        # 4. Caller-isolated balance/approval and delegated transfer checks
        if fn_name in (
            "approve",
            "setApprovalForAll",
            "increaseApproval",
            "decreaseApproval",
            "increaseAllowance",
            "decreaseAllowance",
        ):
            if re.search(r"\b(?:msg\.sender|_msgSender)\b", full_body):
                return True
        if fn_name == "transfer":
            if re.search(r"\b(?:msg\.sender|_msgSender)\b", full_body) and not re.search(
                r"\bowner\s*=", full_body
            ):
                return True
        if fn_name in ("transferFrom", "safeTransferFrom", "burnFrom"):
            inverted_allow = re.search(
                r"require\s*\([^;{}]*(?:\b(?:_?value|_?amount|tokens)\s*>=?\s*(?:allowance|_allowances|allowed)\b|"
                r"\b(?:allowance|_allowances|allowed)\b[^;{}]*<=?\s*\b(?:_?value|_?amount|tokens)\b)",
                full_body,
            )
            if not inverted_allow and re.search(
                r"\b(?:allowance|_allowances|allowed|_spendAllowance|_isApprovedOrOwner|isApprovedForAll|getApproved)\b",
                full_body,
            ):
                return True
        if fn_name == "burn":
            if re.search(r"\[\s*(?:msg\.sender|_msgSender\s*\(\))\s*\]", full_body) or re.search(
                r"_burn\s*\(\s*(?:msg\.sender|_msgSender\s*\(\))", full_body
            ):
                return True

        # 5. Payable deposit without outbound transfers or privilege mutations
        if "payable" in target_f["hdr"] and not re.search(
            r"\b(?:owner|_owner|admin|selfdestruct|suicide|delegatecall)\b", full_body
        ):
            if not re.search(r"\.(?:transfer|send|call)\b", full_body):
                return True

        return False

    kept: List[dict] = []
    for fd in raw_findings:
        cls = fd["class"]
        raw_fn = fd.get("function", "") or ""
        fn = raw_fn.split("(")[0].split(".")[-1].strip()
        fd = dict(fd, function=fn)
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
        if cls == "access_control":
            if is_target_func_guarded(fn):
                continue

        kept.append(fd)

    # Same-function ULC/AC overlap resolution (favor ULC)
    if any(x["class"] == "unchecked_calls" for x in kept):
        ulc_fns = {x["function"] for x in kept if x["class"] == "unchecked_calls" and x["function"]}
        kept = [
            x
            for x in kept
            if not (x["class"] == "access_control" and (not x["function"] or x["function"] in ulc_fns))
        ]
    return kept


# Backward-compatible alias
verify_pact_findings_sacd = verify_transitive_guards
