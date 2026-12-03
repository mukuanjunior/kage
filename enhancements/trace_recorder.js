/*
 * trace_recorder.js
 *
 * Enhancement to Step 3 (check_function_hunter.js): that module only
 * finds a check if detection ends in exit/abort/raise/kill. Documented
 * RASP behavior includes responses that DON'T crash the app — silently
 * flagging state, degrading a feature, or reporting to a backend while
 * the app keeps running normally. A trigger-based hunter is blind to
 * all of that.
 *
 * This module drops the "wait for a trigger" assumption entirely. It
 * just records the FULL ordered sequence of basic blocks (as
 * module+offset, so it's comparable across separate process runs even
 * with ASLR) executed by a thread for the duration you let it run.
 *
 * The idea: run the exact same user scenario twice —
 *   1. once "clean"   (no additional hooks/instrumentation active
 *                       beyond this recorder itself)
 *   2. once "tampered" (with whatever you're testing detection
 *                       against already attached: another Frida script,
 *                       a loaded hook, a modified library, etc.)
 * — then diff the two recordings with trace_diff.py. The first point
 * where the two sequences diverge is where the app's control flow
 * reacted to the tampering — regardless of whether that reaction ends
 * in a crash, a silent flag, or a network call.
 *
 * Caveat this doesn't solve: the recorder itself is Frida-based, so a
 * RASP that specifically detects "is Frida's Stalker active" will see
 * it in BOTH runs and it won't show up as a diff. This narrows what the
 * diff can find to the delta introduced by whatever you vary BETWEEN
 * the two runs, not to "detects any instrumentation at all." Worth
 * stating as a known limitation rather than glossing over it.
 *
 * Usage:
 *   frida -U -f <package> -l trace_recorder.js --no-pause
 *   > recordStart()
 *   ... drive the app through the scenario ...
 *   > recordStop("clean")       // writes /data/local/tmp/clean_trace.json
 *   (restart the app with your tampering active, repeat the same
 *    scenario, then:)
 *   > recordStop("tampered")    // writes /data/local/tmp/tampered_trace.json
 */

'use strict';

const MAX_BLOCKS = 500000; // safety cap so a long session doesn't exhaust memory

let rstate = null;

function resetRState() {
  // timeIndex is a SPARSE (index -> Date.now()) mapping, sampled only
  // when the wall-clock millisecond changes, not per block. That keeps
  // overhead low while still letting correlate_layers.py line up a
  // block index with roughly when it ran — enough resolution to match
  // against the Java-layer hits from java_trace_hook.js, which are
  // timestamped at call granularity, not basic-block granularity.
  rstate = { blocks: [], timeIndex: [], capped: false, lastT: 0 };
}

function recordStart() {
  resetRState();
  const tid = Process.getCurrentThreadId();
  Stalker.follow(tid, {
    transform: function (iterator) {
      let block = iterator.next();
      const addr = block.address;
      if (rstate.blocks.length < MAX_BLOCKS) {
        const mod = Process.findModuleByAddress(addr);
        rstate.blocks.push(
          mod ? `${mod.name}+${addr.sub(mod.base)}` : addr.toString()
        );
        const now = Date.now();
        if (now !== rstate.lastT) {
          rstate.timeIndex.push([rstate.blocks.length - 1, now]);
          rstate.lastT = now;
        }
      } else if (!rstate.capped) {
        rstate.capped = true;
        send({ type: 'warning', message: `Hit MAX_BLOCKS=${MAX_BLOCKS}, further blocks not recorded.` });
      }
      do {
        iterator.keep();
      } while ((block = iterator.next()) !== null);
    },
  });
  send({ type: 'record_armed', threadId: tid });
}

function recordStop(label) {
  Stalker.unfollow();
  Stalker.flush();
  const outPath = `/data/local/tmp/${label}_trace.json`;
  try {
    const f = new File(outPath, 'w');
    f.write(JSON.stringify({ blocks: rstate.blocks, timeIndex: rstate.timeIndex }));
    f.close();
    send({
      type: 'record_saved',
      path: outPath,
      blockCount: rstate.blocks.length,
      capped: rstate.capped,
    });
  } catch (e) {
    send({ type: 'record_save_error', error: e.toString() });
  }
  return { path: outPath, blockCount: rstate.blocks.length };
}

rpc.exports = { recordStart, recordStop };
globalThis.recordStart = recordStart;
globalThis.recordStop = recordStop;
