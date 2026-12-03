#!/usr/bin/env python3
"""
correlate_layers.py

The new capability this toolkit adds over every prior-art tool we
reviewed (akane-injector, the bryanshake pentesting-skill repo, MASTG
write-ups): none of them line up Java-layer and native-layer events on
one timeline. Each analyzes one layer in isolation.

This script takes:
  - a trace_recorder.js dump (native basic-block trail + sparse time
    index) for the TAMPERED run
  - a java_trace_hook.js dump (Java-layer API hits with timestamps) for
    the SAME tampered run
  - the divergence result from trace_diff.py (native layer: where did
    control flow first differ from the clean run)

...and answers the question neither trace_diff.py nor java_trace_hook.js
can answer alone: "was there a Java-layer check that fired shortly
before the native divergence?" If so, that's evidence the Java check
FEEDS the native one (e.g. a root-detection result gets passed into
native code that decides how to react) rather than the two being
unrelated checks that both happen to exist.

This is a correlation heuristic (temporal proximity), not a proof of
data flow. Use it to prioritize which Java hit to look at first, not as
a definitive causal claim — confirm the real link by reading the code
at both points.

Usage:
    python3 correlate_layers.py \
        --native-trace tampered_trace.json \
        --java-trace tampered_java.json \
        --divergence-index 1842 \
        --window-ms 500
"""
import argparse
import json


def load_native(path):
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict) and "timeIndex" in data:
        return data["timeIndex"]  # list of [blockIndex, timestampMs]
    raise ValueError(
        f"{path} has no 'timeIndex' — re-record with the current "
        "trace_recorder.js (older dumps were a bare block array with no "
        "timestamps and can't be correlated)."
    )


def load_java(path):
    with open(path) as f:
        return json.load(f)  # list of {api, detail, timestamp}


def time_at_block_index(time_index, target_index):
    """time_index is sparse and sorted by blockIndex. Find the closest
    sampled timestamp at or before target_index."""
    best = None
    for block_idx, ts in time_index:
        if block_idx <= target_index:
            best = ts
        else:
            break
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--native-trace", required=True,
                     help="trace_recorder.js dump for the tampered run (needs timeIndex)")
    ap.add_argument("--java-trace", required=True,
                     help="java_trace_hook.js dump for the SAME tampered run")
    ap.add_argument("--divergence-index", type=int, required=True,
                     help="divergence_index reported by trace_diff.py for this run")
    ap.add_argument("--window-ms", type=int, default=500,
                     help="How many ms before the native divergence to look for a preceding Java hit")
    args = ap.parse_args()

    time_index = load_native(args.native_trace)
    java_hits = load_java(args.java_trace)

    divergence_ts = time_at_block_index(time_index, args.divergence_index)
    if divergence_ts is None:
        print(json.dumps({
            "error": "Could not resolve a timestamp for this divergence_index. "
                     "It may be before the first sampled timeIndex entry."
        }, indent=2))
        return

    window_start = divergence_ts - args.window_ms
    preceding_hits = [
        h for h in java_hits
        if window_start <= h["timestamp"] <= divergence_ts
    ]
    preceding_hits.sort(key=lambda h: h["timestamp"])

    result = {
        "divergence_index": args.divergence_index,
        "divergence_timestamp_approx": divergence_ts,
        "window_ms": args.window_ms,
        "java_hits_preceding_divergence": preceding_hits,
    }
    if preceding_hits:
        result["note"] = (
            "These Java-layer calls happened shortly before the native "
            "control-flow divergence. Worth checking whether the result of "
            "the LAST one here (closest to the divergence) is what the "
            "native check is actually reading — that's the likely "
            "Java-to-native handoff point."
        )
    else:
        result["note"] = (
            "No Java-layer hits in this window — the native divergence "
            "likely isn't fed by any of the Java APIs java_trace_hook.js "
            "currently watches. Either the check is purely native, or it "
            "depends on a Java API not yet hooked (extend armJavaHooks())."
        )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
