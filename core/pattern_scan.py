#!/usr/bin/env python3
"""
pattern_scan.py

Takes the candidate offsets dumped by check_function_hunter.js (huntReport
JSON) and a copy of the target .so, then flags which candidates sit near a
classic "compare, then branch to an exit path" shape:

    CMP/TST/SUBS ...
    B.EQ / B.NE / B.CC / B.CS  -> (a block that ends up calling exit/abort)

This does NOT prove a candidate is a RASP check — it just raises confidence
so a human prioritizes review order instead of reading the whole .so top to
bottom. Needs `capstone` (pip install capstone --break-system-packages).

Usage:
    python3 pattern_scan.py --so libtarget.so --report hunt_report.json \
        --window 64
"""
import argparse
import json
import sys

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except ImportError:
    sys.exit("Missing dependency: pip install capstone --break-system-packages")

BRANCH_MNEMONICS = {
    "b.eq", "b.ne", "b.cc", "b.cs", "b.lo", "b.hs",
    "b.le", "b.ge", "b.lt", "b.gt", "cbz", "cbnz", "tbz", "tbnz",
}
COMPARE_MNEMONICS = {"cmp", "cmn", "tst", "subs", "adds", "ands"}


def load_so_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def disasm_window(code, base_addr, offset, window):
    """Disassemble `window` bytes of ARM64 code centered on `offset`."""
    start = max(0, offset - window // 2)
    end = min(len(code), offset + window // 2)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = False
    return list(md.disasm(code[start:end], base_addr + start))


def score_candidate(instructions):
    """Look for a compare mnemonic followed within a few instructions by a
    conditional branch. Returns a confidence score (0 = no pattern found)."""
    score = 0
    hits = []
    for i, insn in enumerate(instructions):
        mnem = insn.mnemonic.lower()
        if mnem in COMPARE_MNEMONICS:
            # look ahead a short distance for a conditional branch
            for j in range(i + 1, min(i + 5, len(instructions))):
                next_mnem = instructions[j].mnemonic.lower()
                if next_mnem in BRANCH_MNEMONICS:
                    score += 1
                    hits.append({
                        "compare": f"{insn.mnemonic} {insn.op_str}",
                        "compare_addr": hex(insn.address),
                        "branch": f"{instructions[j].mnemonic} {instructions[j].op_str}",
                        "branch_addr": hex(instructions[j].address),
                    })
                    break
    return score, hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--so", required=True, help="Path to the extracted .so")
    ap.add_argument("--report", required=True,
                     help="hunt_report.json from check_function_hunter.js "
                          "(the 'topCandidates' array, each with an 'offset')")
    ap.add_argument("--window", type=int, default=64,
                     help="Bytes of code to disassemble around each offset")
    ap.add_argument("--base", type=lambda x: int(x, 0), default=0,
                     help="Base address to use for display (default 0x0, "
                          "i.e. file-relative)")
    args = ap.parse_args()

    code = load_so_bytes(args.so)
    with open(args.report) as f:
        report = json.load(f)

    candidates = report.get("topCandidates", report if isinstance(report, list) else [])
    results = []

    for cand in candidates:
        offset_str = cand.get("offset")
        if offset_str is None:
            continue
        offset = int(offset_str, 16) if offset_str.startswith("0x") else int(offset_str)
        instructions = disasm_window(code, args.base, offset, args.window)
        score, hits = score_candidate(instructions)
        results.append({
            "candidate_offset": hex(offset),
            "hunter_score": cand.get("score"),
            "hunter_hits": cand.get("hits"),
            "pattern_score": score,
            "pattern_hits": hits,
        })

    # Prioritize: candidates seen often by the hunter AND showing the
    # compare->branch-to-exit shape nearby.
    results.sort(key=lambda r: (r["pattern_score"], r["hunter_score"] or 0), reverse=True)

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
