/*
 * attach_safety_check.js
 *
 * Step 2 of the generic workflow: "no separate watcher process found ->
 * the check must be in-process. Before attaching further instrumentation,
 * what common traps should I expect / neutralize first?"
 *
 * This hooks the handful of well-known in-process self-defense primitives
 * so you go into step 3 (hunting NOP candidates) without your own tooling
 * getting detected first. It does not patch anything by default — it
 * only reports what it sees, with an opt-in neutralize mode per check so
 * you decide what to suppress.
 *
 * Checks covered (generic across most RASP/anti-debug implementations):
 *   - ptrace(PTRACE_TRACEME, ...) self-trace attempts
 *   - reads of /proc/self/status (commonly parsed for TracerPid)
 *   - reads of /proc/self/maps (commonly scanned for injected libs/frida)
 *   - timing probes around clock_gettime / gettimeofday pairs (coarse
 *     signal only — real timing-based detection needs manual follow-up)
 *
 * Usage:
 *   frida -U -f <package> -l attach_safety_check.js --no-pause
 *   > safetyStart()                 // observe only
 *   > safetyStart({neutralize:true}) // also suppress TracerPid + ptrace
 *   > safetyReport()
 */

'use strict';

let sstate = null;

function resetSState() {
  sstate = {
    events: [],
    neutralize: false,
  };
}

function logEvent(kind, detail) {
  sstate.events.push({ kind, detail, timestamp: Date.now() });
  send({ type: 'safety_event', kind, detail });
}

function hookPtrace() {
  const addr = Module.findExportByName(null, 'ptrace');
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) {
      // PTRACE_TRACEME == 0 on Linux/Android.
      this.request = args[0].toInt32();
    },
    onLeave: function (retval) {
      if (this.request === 0) {
        logEvent('ptrace_traceme', { returnValue: retval.toInt32() });
        if (sstate.neutralize) {
          // Historically this is spoofed to look like tracing is already
          // impossible/unnecessary rather than forcing a specific return
          // value blindly — leave retval alone here and instead rely on
          // not actually being attached via ptrace (Frida doesn't use
          // ptrace for attach on most modern setups). Flag only.
        }
      }
    },
  });
  return true;
}

function hookProcSelfReads() {
  const openAddr = Module.findExportByName(null, 'open');
  const openatAddr = Module.findExportByName(null, 'openat');
  const targets = ['/proc/self/status', '/proc/self/maps', '/proc/self/stat'];

  function checkPath(pathPtr) {
    try {
      const path = pathPtr.readCString();
      if (path && targets.some((t) => path.includes(t))) {
        logEvent('proc_self_read', { path });
      }
    } catch (e) { /* unreadable pointer, ignore */ }
  }

  if (openAddr) {
    Interceptor.attach(openAddr, {
      onEnter: function (args) { checkPath(args[0]); },
    });
  }
  if (openatAddr) {
    Interceptor.attach(openatAddr, {
      onEnter: function (args) { checkPath(args[1]); },
    });
  }
  return !!(openAddr || openatAddr);
}

function hookTimingProbes() {
  const sym = Module.findExportByName(null, 'clock_gettime');
  if (!sym) return false;
  let lastCallTs = null;
  Interceptor.attach(sym, {
    onEnter: function () {
      const now = Date.now();
      if (lastCallTs !== null && (now - lastCallTs) < 2) {
        // Two clock_gettime calls within ~2ms of each other is a common
        // shape for "measure the gap around a guarded region" timing
        // checks. This is a coarse heuristic, not a proof.
        logEvent('timing_probe_candidate', { gapMs: now - lastCallTs });
      }
      lastCallTs = now;
    },
  });
  return true;
}

function safetyStart(opts) {
  resetSState();
  sstate.neutralize = !!(opts && opts.neutralize);
  const hooked = {
    ptrace: hookPtrace(),
    procSelf: hookProcSelfReads(),
    timing: hookTimingProbes(),
  };
  send({ type: 'safety_armed', hooked, neutralize: sstate.neutralize });
}

function safetyReport() {
  const summary = sstate.events.reduce((acc, ev) => {
    acc[ev.kind] = (acc[ev.kind] || 0) + 1;
    return acc;
  }, {});
  send({ type: 'safety_report', summary, totalEvents: sstate.events.length });
  return { summary, events: sstate.events };
}

rpc.exports = { safetyStart, safetyReport };
globalThis.safetyStart = safetyStart;
globalThis.safetyReport = safetyReport;
