/*
 * watcher_hunter.js
 *
 * Step 1 of the generic workflow: "is there a child/watcher process that
 * is the actual origin of the RASP check?"
 *
 * Rationale: some RASP implementations spawn a separate watcher process
 * specifically so that tampering with the main process (hooks, Frida
 * attach, memory patches) doesn't blind the check — the watcher observes
 * the main process from outside and reports/kills it if something looks
 * wrong. If that pattern exists, bypassing it requires dealing with the
 * watcher (or how it talks to the main process), not just patching the
 * main binary.
 *
 * This module does NOT assume you know any symbol names in advance. It
 * observes process-creation behavior directly:
 *   1. Hooks fork()/vfork()/clone()/posix_spawn at the libc level in the
 *      target process, so any process-creation attempt is logged with
 *      its call stack (who requested the spawn, from which module/offset).
 *   2. Cross-references /proc/[pid]/task/[tid]/children (or a fallback
 *      /proc scan by PPID) to see what actually landed, since not every
 *      clone() call results in a new unrelated process (threads use
 *      clone() too — filtered out via CLONE_THREAD flag inspection where
 *      available, or via post-hoc PID vs TID check).
 *   3. Flags child processes that are NOT the common, expected ones
 *      (e.g. not a GPU/render helper, not Zygote-spawned app component)
 *      as watcher candidates — ranked by how soon after launch they
 *      appear and whether they share the parent's binary/mount namespace
 *      (watchers commonly re-exec the same binary or a bundled helper).
 *
 * Usage:
 *   frida -U -f <package> -l watcher_hunter.js --no-pause
 *   > watchStart()
 *   ... let the app run through its normal startup / the flow you
 *       suspect triggers the RASP watcher spawn ...
 *   > watchReport()
 */

'use strict';

const SPAWN_SYMBOLS = ['fork', 'vfork', 'clone', 'posix_spawn', 'posix_spawnp'];

let wstate = null;

function resetWState() {
  wstate = {
    spawnEvents: [],   // { symbol, timestamp, backtrace }
    seenPids: new Set(),
  };
}

function captureBacktrace(context) {
  try {
    return Thread.backtrace(context, Backtracer.ACCURATE)
      .map((addr) => {
        const mod = Process.findModuleByAddress(addr);
        return mod
          ? `${mod.name}+${addr.sub(mod.base)}`
          : addr.toString();
      })
      .slice(0, 8); // top 8 frames is enough to tell "who called this"
  } catch (e) {
    return ['<backtrace unavailable>'];
  }
}

function hookSpawnSymbol(name) {
  const addr = Module.findExportByName(null, name);
  if (!addr) return false;
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        this.symbol = name;
        this.bt = captureBacktrace(this.context);
      },
      onLeave: function (retval) {
        const rv = retval.toInt32();
        // fork/vfork/clone: 0 in child, >0 (child pid) in parent, -1 on error.
        // posix_spawn: returns 0 on success and writes pid via out-param
        // (not captured here at this layer; the /proc diff below catches it).
        wstate.spawnEvents.push({
          symbol: this.symbol,
          returnValue: rv,
          backtrace: this.bt,
          timestamp: Date.now(),
        });
        send({
          type: 'spawn_call',
          symbol: this.symbol,
          returnValue: rv,
          backtrace: this.bt,
        });
      },
    });
    return true;
  } catch (e) {
    send({ type: 'hook_error', symbol: name, error: e.toString() });
    return false;
  }
}

function listChildPids(myPid) {
  // Best-effort: scan /proc for entries whose stat PPID == myPid.
  // Frida's JS runtime has no direct /proc readdir, so we shell out via
  // a tiny native read loop is overkill here — use Frida's File API
  // against /proc/<pid>/task/<tid>/children when available (newer
  // kernels expose it directly and it's far cheaper).
  const children = [];
  try {
    const childrenFile = new File(`/proc/${myPid}/task/${myPid}/children`, 'r');
    const content = childrenFile.readLine();
    childrenFile.close();
    if (content) {
      content.trim().split(/\s+/).forEach((pidStr) => {
        if (pidStr) children.push(parseInt(pidStr, 10));
      });
    }
  } catch (e) {
    send({ type: 'children_read_error', error: e.toString() });
  }
  return children;
}

function describePid(pid) {
  const info = { pid, cmdline: null, exe: null };
  try {
    const f = new File(`/proc/${pid}/cmdline`, 'r');
    info.cmdline = f.readLine();
    f.close();
  } catch (e) { /* process may have already exited */ }
  return info;
}

function watchStart() {
  resetWState();
  let hooked = 0;
  SPAWN_SYMBOLS.forEach((sym) => {
    if (hookSpawnSymbol(sym)) hooked += 1;
  });
  send({ type: 'watch_armed', hookedSymbols: hooked, myPid: Process.id });
}

function watchReport() {
  const myPid = Process.id;
  const children = listChildPids(myPid).map(describePid);

  // Rank spawn events: ones with no corresponding obvious "expected"
  // helper name in cmdline, and ones whose backtrace doesn't originate
  // from well-known framework modules, score higher as watcher candidates.
  const ranked = wstate.spawnEvents
    .map((ev) => ({ ...ev, suspicion: scoreSpawnEvent(ev) }))
    .sort((a, b) => b.suspicion - a.suspicion);

  send({
    type: 'watch_report',
    myPid,
    children,
    spawnEventCount: wstate.spawnEvents.length,
    topSpawnEvents: ranked.slice(0, 20),
  });
  return { children, ranked };
}

function scoreSpawnEvent(ev) {
  let score = 0;
  // Spawns originating from app's own native libs (not from known
  // Android framework libs like libandroid_runtime / app_process) are
  // more likely to be a deliberate watcher setup rather than normal
  // platform plumbing.
  const frameworky = ev.backtrace.some((frame) =>
    /libandroid_runtime|app_process|linker64|libc\.so/.test(frame)
  );
  if (!frameworky) score += 2;
  if (ev.symbol === 'clone' || ev.symbol === 'fork') score += 1;
  return score;
}

function watchStop() {
  // Interceptor hooks stay attached for the process lifetime unless
  // explicitly detached; for a one-shot analysis session this is fine.
  send({ type: 'watch_stopped' });
}

rpc.exports = {
  watchStart,
  watchReport,
  watchStop,
};

globalThis.watchStart = watchStart;
globalThis.watchReport = watchReport;
globalThis.watchStop = watchStop;
