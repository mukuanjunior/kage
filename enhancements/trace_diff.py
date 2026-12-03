#!/usr/bin/env python3
"""
trace_diff.py

Compares two ordered block-trail recordings produced by trace_recorder.js
(one "clean" run, one "tampered" run of the same scenario) and reports
where their control flow first diverges — the candidate check point,
whether or not that check ends in a crash.

Approach:
  1. Find the longest common prefix (both runs do the same thing up to
     some point — app startup, UI navigation, etc.).
  2. From the first mismatch, look ahead a bounded window in the clean
     trace for a block that reappears in the tampered trace (a
     "re-sync" point) — this handles the common case where the tampered
     run takes a short detour (the check + its immediate consequence)
     and then rejoins the same code path.
  3. Blocks in the tampered trace between the divergence point and the
     re-sync point are the candidates: this is the code that only runs
     because of whatever differed between the two recordings.
  4. If no re-sync is found within the window, the two runs have
     permanently diverged (e.g. one of them crashed) — report the
     divergence point itself as the top candidate; that's usually the
     most important case to look at first.

Usage:
    python3 trace_diff.py --clean clean_trace.json --tampered tampered_trace.json \
        --window 300
"""
import argparse
import json


def load_trace(path):
    with open(path) as f:
        data = json.load(f)
    # trace_recorder.js now writes {"blocks": [...], "timeIndex": [...]}
    # instead of a bare array (the timeIndex is what correlate_layers.py
    # uses). Accept both shapes so older bare-array dumps still work.
    if isinstance(data, dict) and "blocks" in data:
        return data["blocks"]
    return data


def find_divergence(clean, tampered):
    n = min(len(clean), len(tampered))
    for i in range(n):
        if clean[i] != tampered[i]:
            return i
    # One trace is a strict prefix of the other — divergence is at the
    # end of the shorter one (e.g. the shorter run exited early).
    return n


def find_resync(clean, tampered, divergence_idx, window):
    """Look for the first block in tampered[divergence_idx:] that also
    appears in clean[divergence_idx:divergence_idx+window]. Returns
    (tampered_resync_idx, clean_resync_idx) or (None, None)."""
    clean_window = clean[divergence_idx:divergence_idx + window]
    clean_lookup = {}
    for offset, block in enumerate(clean_window):
        clean_lookup.setdefault(block, divergence_idx + offset)

    tampered_window = tampered[divergence_idx:divergence_idx + window]
    for offset, block in enumerate(tampered_window):
        if block in clean_lookup:
            return divergence_idx + offset, clean_lookup[block]
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", required=True, help="trace_recorder.js output for the untampered run")
    ap.add_argument("--tampered", required=True, help="trace_recorder.js output for the tampered run")
    ap.add_argument("--window", type=int, default=300,
                     help="How many blocks ahead to search for a re-sync point")
    args = ap.parse_args()

    clean = load_trace(args.clean)
    tampered = load_trace(args.tampered)

    divergence_idx = find_divergence(clean, tampered)
    if divergence_idx >= len(clean) and divergence_idx >= len(tampered):
        print(json.dumps({"result": "identical", "blockCount": len(clean)}, indent=2))
        return

    tampered_resync, clean_resync = find_resync(clean, tampered, divergence_idx, args.window)

    result = {
        "divergence_index": divergence_idx,
        "divergence_block_clean": clean[divergence_idx] if divergence_idx < len(clean) else None,
        "divergence_block_tampered": tampered[divergence_idx] if divergence_idx < len(tampered) else None,
    }

    if tampered_resync is not None:
        candidate_blocks = tampered[divergence_idx:tampered_resync]
        result["resync_found"] = True
        result["resync_index_tampered"] = tampered_resync
        result["resync_index_clean"] = clean_resync
        result["candidate_check_blocks"] = candidate_blocks
        result["note"] = (
            "These blocks ran ONLY in the tampered trace before both runs "
            "rejoined the same code path — review these first, in order."
        )
    else:
        result["resync_found"] = False
        result["candidate_check_blocks"] = tampered[divergence_idx:divergence_idx + 20]
        result["note"] = (
            "No re-sync within the window: the traces permanently diverge here "
            "(one run likely exited, branched to a very different path, or the "
            "window is too small). The divergence point itself is the top "
            "candidate; try increasing --window if you expect a short detour."
        )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
