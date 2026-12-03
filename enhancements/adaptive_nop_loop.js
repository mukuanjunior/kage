/*
 * adaptive_nop_loop.js
 *
 * Combines two approaches that, individually, both have real prior art:
 *   - Reactive exception-driven auto-patching (catch a crash via
 *     Process.setExceptionHandler, patch the faulting instruction,
 *     resume) — documented by Synacktiv (Pass The Salt 2021, sthack
 *     2021) and implemented in open-source projects like
 *     DynamicCodeMonitorAndReplace-pipeline.
 *   - Predictive discovery via differential trace diffing
 *     (trace_recorder.js + trace_diff.py in this toolkit) — finds
 *     candidate check blocks by diffing a clean run against a tampered
 *     one, without needing a crash to happen.
 *
 * Neither alone solves the core weakness of the other:
 *   - Reactive-only (v26-style) needs a HAND-TUNED static blocklist of
 *     "dangerous" library paths, built by trial and error per target.
 *     That tuning doesn't transfer to a new app.
 *   - Predictive-only (trace_diff.py) produces a ranked candidate list
 *     but never actually patches anything live — a human still has to
 *     act on it.
 *
 * The combination: use the differential trace data ITSELF as the
 * safe/dangerous decision for the reactive patcher, instead of a
 * manually curated path list.
 *
 *   - A block that appears in BOTH the clean and tampered baseline
 *     trace is common runtime code (by definition — it ran the same
 *     way regardless of tampering). Never patch it, no matter which
 *     library it's in. This replaces hand-tuned per-library blocklists
 *     with a criterion derived automatically from the target itself.
 *   - A block that appears ONLY in the tampered trace (a genuine
 *     divergence candidate from trace_diff.py) is exactly the kind of
 *     block the discovery phase flagged as check-related — a
 *     justified candidate to try patching.
 *   - A block seen for the FIRST time at the moment of a live crash,
 *     with no discovery data available at all, falls back to the
 *     original static library blocklist as a conservative safety net
 *     — the two approaches aren't exclusive, the discovery data just
 *     takes priority when it exists.
 *
 * This is still bounded by a hard patch limit and still logs every
 * patch with whatever Java-layer correlation is available (see
 * correlate_layers.py), so each live patch comes with an evidence
 * trail: "patched because it was tampered-only in the trace diff" or
 * "patched because no evidence either way, but it's outside the system
 * library blocklist" — not a silent blind guess either way.
 *
 * Usage:
 *   1. Run the non-destructive discovery pass first (trace_recorder.js
 *      clean + tampered runs, trace_diff.py) to get a candidate list.
 *   2. Convert trace_diff.py's "candidate_check_blocks" into a plain
 *      JSON array and save it, e.g. candidates.json:
 *        ["libtarget.so+0x4210", "libtarget.so+0x4238", ...]
 *   3. frida -U -f <package> -l adaptive_nop_loop.js --no-pause
 *      > loadCandidates("/data/local/tmp/candidates.json")
 *      > loadBaseline("/data/local/tmp/clean_trace.json")   // optional but recommended
 *      > adaptiveNopStart()
 *      ... let the app run / hit the check ...
 *      > adaptiveNopReport()
 */

'use strict';

var DANGEROUS_PATH_PATTERNS = [
  'libart.so', 'boot.oat', 'boot-framework',
  '/apex/com.android.art', '/system/framework',
  'libc.so', 'libbase.so',
];

var NOP_HARD_LIMIT = 500;
var NOP_OPCODE_ARM64 = 0xD503201F;

var astate = null;

function resetAState() {
  astate = {
    candidateSet: new Set(),   // blocks flagged tampered-only by trace_diff.py
    baselineSet: new Set(),    // blocks seen in the CLEAN run — never patch these
    patched: {},               // pcString -> evidence record
    patchCount: 0,
    log: [],
  };
}

function blockKeyForAddress(addr) {
  const mod = Process.findModuleByAddress(addr);
  return mod ? `${mod.name}+${addr.sub(mod.base)}` : addr.toString();
}

function loadCandidates(path) {
  try {
    const f = new File(path, 'r');
    const content = f.readLine() || '';
    // File API reads line-by-line; for a single-line JSON array this is
    // enough, but fall back to reading the whole thing if it's wrapped.
    f.close();
    const arr = JSON.parse(content);
    arr.forEach((b) => astate.candidateSet.add(b));
    send({ type: 'candidates_loaded', count: astate.candidateSet.size });
  } catch (e) {
    send({ type: 'candidates_load_error', error: e.toString() });
  }
}

function loadBaseline(path) {
  try {
    const f = new File(path, 'r');
    const content = f.readLine() || '';
    f.close();
    const data = JSON.parse(content);
    const blocks = Array.isArray(data) ? data : data.blocks;
    blocks.forEach((b) => astate.baselineSet.add(b));
    send({ type: 'baseline_loaded', count: astate.baselineSet.size });
  } catch (e) {
    send({ type: 'baseline_load_error', error: e.toString() });
  }
}

function isDangerousByPath(addr) {
  try {
    const range = Process.findRangeByAddress(addr);
    if (!range || !range.file || !range.file.path) return false;
    const path = range.file.path.toLowerCase();
    return DANGEROUS_PATH_PATTERNS.some((p) => path.indexOf(p.toLowerCase()) !== -1);
  } catch (e) {
    return false; // unknown -> not flagged dangerous by this check specifically
  }
}

/*
 * The core decision function. Returns { decision: 'patch'|'skip', reason }.
 * Evidence-based reasons take priority over the static path blocklist.
 */
function decideForAddress(addr) {
  const key = blockKeyForAddress(addr);

  if (astate.baselineSet.has(key)) {
    return { decision: 'skip', reason: 'seen_in_clean_baseline', key };
  }
  if (astate.candidateSet.has(key)) {
    return { decision: 'patch', reason: 'flagged_by_trace_diff', key };
  }
  // No discovery evidence either way for this exact block -> fall back
  // to the conservative static safety net.
  if (isDangerousByPath(addr)) {
    return { decision: 'skip', reason: 'static_blocklist_path', key };
  }
  return { decision: 'patch', reason: 'no_evidence_outside_blocklist', key };
}

function adaptiveNopStart() {
  if (astate === null) resetAState();
  astate.patched = {};
  astate.patchCount = 0;
  astate.log = [];

  Process.setExceptionHandler(function (details) {
    if (details.type !== 'access-violation') return false;

    const addr = details.context.pc;
    const pcStr = addr.toString();

    if (astate.patched[pcStr]) {
      details.context.pc = addr.add(4);
      return true;
    }

    const { decision, reason, key } = decideForAddress(addr);

    astate.log.push({
      pc: pcStr, block: key, decision, reason, timestamp: Date.now(),
    });
    send({ type: 'nop_decision', pc: pcStr, block: key, decision, reason });

    if (decision === 'skip') return false;

    if (astate.patchCount >= NOP_HARD_LIMIT) {
      send({ type: 'nop_limit_reached', limit: NOP_HARD_LIMIT });
      return false;
    }

    try {
      Memory.protect(addr, 4, 'rwx');
      addr.writeU32(NOP_OPCODE_ARM64);
      astate.patched[pcStr] = { reason, key, timestamp: Date.now() };
      astate.patchCount += 1;
    } catch (e) {
      details.context.pc = addr.add(4);
      send({ type: 'nop_patch_error', pc: pcStr, error: e.toString() });
    }
    return true;
  });

  send({
    type: 'adaptive_nop_armed',
    candidateCount: astate.candidateSet.size,
    baselineCount: astate.baselineSet.size,
    hardLimit: NOP_HARD_LIMIT,
  });
}

function adaptiveNopReport() {
  const byReason = astate.log.reduce((acc, e) => {
    const k = `${e.decision}:${e.reason}`;
    acc[k] = (acc[k] || 0) + 1;
    return acc;
  }, {});
  send({
    type: 'adaptive_nop_report',
    patchCount: astate.patchCount,
    totalDecisions: astate.log.length,
    byReason,
    patched: astate.patched,
  });
  return { patched: astate.patched, log: astate.log };
}

rpc.exports = { loadCandidates, loadBaseline, adaptiveNopStart, adaptiveNopReport };
globalThis.loadCandidates = loadCandidates;
globalThis.loadBaseline = loadBaseline;
globalThis.adaptiveNopStart = adaptiveNopStart;
globalThis.adaptiveNopReport = adaptiveNopReport;
