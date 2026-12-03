/*
 * check_function_hunter.js
 *
 * Semi-automated RASP "check function" candidate hunter.
 * Goal: narrow down WHICH native instructions are worth manually
 * inspecting/NOP-ing, instead of manually walking the whole binary.
 *
 * Core idea:
 *   1. Instrument process-exit / abort / kill paths (the "RASP trigger"
 *      outcomes you already observe when a check fails).
 *   2. Use Frida Stalker to record the basic-block trail executed
 *      shortly BEFORE that trigger fires (a bounded trace window, not
 *      the whole app run — keeps overhead sane).
 *   3. Run the same flow multiple times (clean run vs. tampered run:
 *      e.g. with Frida attached, with a hook installed, with a modified
 *      so loaded) and diff the basic-block sets.
 *   4. Blocks that appear ONLY in the "detected" run, close to the
 *      trigger, are check-function candidates. Score them instead of
 *      blindly trusting one run.
 *   5. For each candidate block, disassemble and flag classic
 *      compare-then-branch-to-exit patterns (CMP/TST/SUBS + B.EQ/B.NE/
 *      B.CC ... -> exit()/abort()/__android_log_print("FATAL")/raise()).
 *
 * This is a DISCOVERY AID, not an auto-patcher. It outputs ranked
 * candidates; a human still decides what to NOP. That's intentional:
 * full-auto patching on unverified candidates is how you brick runtime
 * behavior or miss the real check while disabling something harmless.
 *
 * Usage pattern:
 *   frida -U -f <package> -l check_function_hunter.js --no-pause
 *   > huntStart()        // arm the trigger hooks + stalker
 *   ... interact with the app until it gets detected/killed ...
 *   > huntReport()       // dump ranked candidates as JSON
 *
 * Run it twice (baseline vs tampered) and compare huntReport() outputs
 * externally (diff the candidate lists) to cut false positives.
 */

'use strict';

const CONFIG = {
  // How many basic blocks of history to keep per thread before a trigger.
  traceWindow: 200,
  // Native symbols that typically mark "RASP decided to kill us".
  triggerSymbols: [
    'exit', '_exit', 'abort', 'raise', 'kill',
  ],
  // Optional: known trigger addresses you've already located manually
  // (fill in per-target; leave empty for symbol-based discovery only).
  triggerAddresses: [],
};

let state = null;

function resetState() {
  state = {
    perThreadTrail: new Map(),   // threadId -> array of block addrs (ring buffer)
    candidates: new Map(),       // addr(string) -> { hits, module, offset }
    triggerHits: 0,
  };
}

function pushTrail(threadId, addr) {
  let trail = state.perThreadTrail.get(threadId);
  if (!trail) {
    trail = [];
    state.perThreadTrail.set(threadId, trail);
  }
  trail.push(addr.toString());
  if (trail.length > CONFIG.traceWindow) trail.shift();
}

function scoreTrailOnTrigger(threadId) {
  const trail = state.perThreadTrail.get(threadId);
  if (!trail) return;
  // Weight more recent blocks (closer to the trigger) higher.
  trail.forEach((addrStr, idx) => {
    const weight = (idx + 1) / trail.length; // 0..1, closer to trigger = closer to 1
    const existing = state.candidates.get(addrStr);
    if (existing) {
      existing.hits += 1;
      existing.score += weight;
    } else {
      const addr = ptr(addrStr);
      const mod = Process.findModuleByAddress(addr);
      state.candidates.set(addrStr, {
        addr: addrStr,
        module: mod ? mod.name : null,
        offset: mod ? addr.sub(mod.base).toString() : null,
        hits: 1,
        score: weight,
      });
    }
  });
  state.triggerHits += 1;
}

function armStalkerForThread(threadId) {
  Stalker.follow(threadId, {
    events: { call: false, ret: false, exec: false },
    onCallSummary: function () {},
    // Basic-block level transform keeps overhead far lower than
    // instruction-level tracing while still giving us control-flow
    // granularity good enough for candidate ranking.
    transform: function (iterator) {
      let block = iterator.next();
      const startAddr = block.address;
      pushTrail(threadId, startAddr);
      do {
        iterator.keep();
      } while ((block = iterator.next()) !== null);
    },
  });
}

function hookTrigger(name) {
  const addr = Module.findExportByName(null, name);
  if (!addr) return false;
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        const tid = Process.getCurrentThreadId();
        scoreTrailOnTrigger(tid);
        send({
          type: 'trigger_hit',
          symbol: name,
          threadId: tid,
          timestamp: Date.now(),
        });
      },
    });
    return true;
  } catch (e) {
    send({ type: 'hook_error', symbol: name, error: e.toString() });
    return false;
  }
}

function huntStart() {
  resetState();
  let hooked = 0;
  CONFIG.triggerSymbols.forEach((sym) => {
    if (hookTrigger(sym)) hooked += 1;
  });
  CONFIG.triggerAddresses.forEach((addrStr) => {
    try {
      Interceptor.attach(ptr(addrStr), {
        onEnter: function () {
          scoreTrailOnTrigger(Process.getCurrentThreadId());
        },
      });
      hooked += 1;
    } catch (e) {
      send({ type: 'hook_error', symbol: addrStr, error: e.toString() });
    }
  });

  // Follow the main thread by default; attach more threads as needed
  // via armStalkerForThread(tid) if the RASP check runs off-thread.
  armStalkerForThread(Process.getCurrentThreadId());

  send({ type: 'hunt_armed', hookedTriggers: hooked });
}

function huntReport() {
  const ranked = Array.from(state.candidates.values())
    .sort((a, b) => b.score - a.score)
    .slice(0, 50); // top 50 candidates
  send({
    type: 'hunt_report',
    triggerHits: state.triggerHits,
    candidateCount: state.candidates.size,
    topCandidates: ranked,
  });
  return ranked;
}

function huntStop() {
  Stalker.unfollow();
  Stalker.flush();
}

rpc.exports = {
  huntStart,
  huntReport,
  huntStop,
};

// Convenience globals when running interactively via `frida -l`.
globalThis.huntStart = huntStart;
globalThis.huntReport = huntReport;
globalThis.huntStop = huntStop;
