/*
 * syscall_watch.js
 *
 * Enhancement to Step 1/2 (watcher_hunter.js / attach_safety_check.js):
 * those modules hook fork/clone/ptrace/etc. by SYMBOL NAME via
 * Module.findExportByName + Interceptor.attach. That misses any RASP
 * that invokes the syscall directly via an `svc #0` instruction instead
 * of going through the libc wrapper — a documented evasion against
 * exactly this kind of symbol-based hooking.
 *
 * This module instruments at the INSTRUCTION level instead: it walks
 * every basic block Stalker compiles, finds `svc` instructions, and at
 * each one reads the syscall number from x8 (AArch64 calling convention)
 * right before the instruction executes. This catches a raw syscall
 * regardless of whether it went through libc, a custom wrapper, or
 * hand-written assembly.
 *
 * Only a handful of syscall numbers are resolved to names here (the ones
 * relevant to steps 1/2: process creation, ptrace, process termination).
 * AArch64 syscall numbers are architecture-specific and differ from
 * ARM32/x86 — this table is for arm64 only; extend SYSCALL_TABLE if you
 * need others or are targeting a different ABI.
 *
 * Usage:
 *   frida -U -f <package> -l syscall_watch.js --no-pause
 *   > syscallWatchStart()
 *   ... drive the app through the flow you're analyzing ...
 *   > syscallWatchReport()
 */

'use strict';

// arm64 (AArch64) syscall numbers, subset relevant to process-creation
// and anti-debug detection. Source: Linux arm64 unistd.h syscall table.
const SYSCALL_TABLE = {
  93: 'exit',
  94: 'exit_group',
  117: 'ptrace',
  129: 'kill',
  131: 'tgkill',
  220: 'clone',
  221: 'execve',
  281: 'execveat',
  // clone3 (newer kernels use this instead of clone for some paths)
  435: 'clone3',
};

let swstate = null;

function resetSwState() {
  swstate = {
    hits: [],
    instrumentedModules: new Set(),
  };
}

function moduleOffsetOf(addr) {
  const mod = Process.findModuleByAddress(addr);
  if (!mod) return { module: null, offset: null };
  return { module: mod.name, offset: addr.sub(mod.base).toString() };
}

function recordSyscallHit(pc, syscallNum) {
  const { module, offset } = moduleOffsetOf(pc);
  const name = SYSCALL_TABLE[syscallNum] || `#${syscallNum}`;
  const entry = { pc: pc.toString(), module, offset, syscallNum, name, timestamp: Date.now() };
  swstate.hits.push(entry);
  // Only the interesting ones are surfaced live; everything else still
  // gets recorded for the final report in case it matters in context.
  if (SYSCALL_TABLE[syscallNum]) {
    send({ type: 'raw_syscall', ...entry });
  }
}

function armSyscallWatchForThread(threadId) {
  Stalker.follow(threadId, {
    transform: function (iterator) {
      let instruction = iterator.next();
      do {
        // Stalker's transform gives Instruction objects; mnemonic is
        // lowercase ('svc') on arm64 for the supervisor-call opcode.
        if (instruction.mnemonic === 'svc') {
          const insnAddr = instruction.address;
          iterator.putCallout(function (context) {
            // x8 holds the syscall number per the AArch64 Linux ABI.
            const syscallNum = context.x8 ? context.x8.toInt32() : null;
            if (syscallNum !== null) {
              recordSyscallHit(insnAddr, syscallNum);
            }
          });
        }
        iterator.keep();
      } while ((instruction = iterator.next()) !== null);
    },
  });
}

function syscallWatchStart() {
  resetSwState();
  armSyscallWatchForThread(Process.getCurrentThreadId());
  send({ type: 'syscall_watch_armed', arch: Process.arch });
  if (Process.arch !== 'arm64') {
    send({
      type: 'warning',
      message: 'SYSCALL_TABLE is arm64-specific; numbers will be wrong on this arch.',
    });
  }
}

function syscallWatchReport() {
  const interesting = swstate.hits.filter((h) => SYSCALL_TABLE[h.syscallNum]);
  send({
    type: 'syscall_watch_report',
    totalInstrumentedSyscalls: swstate.hits.length,
    interestingCount: interesting.length,
    interestingHits: interesting.slice(0, 200),
  });
  return interesting;
}

function syscallWatchStop() {
  Stalker.unfollow();
  Stalker.flush();
}

rpc.exports = { syscallWatchStart, syscallWatchReport, syscallWatchStop };
globalThis.syscallWatchStart = syscallWatchStart;
globalThis.syscallWatchReport = syscallWatchReport;
globalThis.syscallWatchStop = syscallWatchStop;
