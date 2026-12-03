/*
 * java_trace_hook.js
 *
 * Enhancement, new axis (not covered by watcher_hunter / syscall_watch /
 * trace_recorder, which are all native-layer-only): Android RASP checks
 * are frequently SPLIT across two layers —
 *   - Java/ART layer: cheap, common checks (root marker files via
 *     PackageManager, Debug.isDebuggerConnected, Settings.Secure values,
 *     su-binary probing via Runtime.exec, package verifier state)
 *   - Native layer: harder-to-replicate checks (integrity hashing,
 *     anti-hook, anti-ptrace)
 *
 * Every other module in this toolkit (and every piece of prior art we
 * reviewed — MASTG writeups, the bryanshake pentesting-skill repo,
 * akane-injector) analyzes ONE of these layers in isolation. None of
 * them correlate "a Java-layer check fired, and N milliseconds later
 * native control flow diverged" into a single timeline. That
 * correlation is the actual new capability here: it's the difference
 * between "the root check is in Java" and "the root check is in Java,
 * and it's the Java check that FEEDS the native divergence we saw at
 * block X" — the second is what tells you where the real decision
 * point is when the two layers hand off to each other.
 *
 * This module hooks the common Java-layer check surface and timestamps
 * every call with the same clock (Date.now()) that trace_recorder.js
 * uses, so the two JSON outputs can be merged and sorted later by
 * correlate_layers.py.
 *
 * Usage:
 *   frida -U -f <package> -l java_trace_hook.js --no-pause
 *   > javaTraceStart()
 *   ... drive the app through the scenario (ideally at the same time as
 *       trace_recorder.js is running for the native side — Frida allows
 *       loading multiple agent scripts in one session) ...
 *   > javaTraceStop("tampered")   // writes /data/local/tmp/tampered_java.json
 */

'use strict';

let jstate = null;

function resetJState() {
  jstate = { hits: [] };
}

function logJavaHit(api, detail) {
  const entry = { api, detail, timestamp: Date.now() };
  jstate.hits.push(entry);
  send({ type: 'java_hit', ...entry });
}

function safeHook(className, methodName, overloadArgsTypes, onCall) {
  try {
    const klass = Java.use(className);
    const method = overloadArgsTypes
      ? klass[methodName].overload(...overloadArgsTypes)
      : klass[methodName];
    method.implementation = function (...args) {
      const retval = method.apply(this, args);
      try {
        onCall(args, retval);
      } catch (e) { /* never let a logging bug break the hooked call */ }
      return retval;
    };
    return true;
  } catch (e) {
    send({ type: 'java_hook_error', className, methodName, error: e.toString() });
    return false;
  }
}

function armJavaHooks() {
  const hooked = {};

  // Common anti-debug check.
  hooked.isDebuggerConnected = safeHook('android.os.Debug', 'isDebuggerConnected', [], (args, ret) => {
    logJavaHit('Debug.isDebuggerConnected', { returned: ret });
  });

  // Root/package presence probing (Magisk, su apps, Frida-related
  // packages, root-management apps, etc. are usually checked via this).
  hooked.getInstalledApplications = safeHook(
    'android.app.ApplicationPackageManager', 'getInstalledApplications', ['int'],
    (args, ret) => {
      logJavaHit('PackageManager.getInstalledApplications', { flags: args[0] });
    }
  );
  hooked.getPackageInfo = safeHook(
    'android.app.ApplicationPackageManager', 'getPackageInfo', ['java.lang.String', 'int'],
    (args, ret) => {
      logJavaHit('PackageManager.getPackageInfo', { packageName: args[0], flags: args[1] });
    }
  );

  // su-binary / root-file probing commonly goes through Runtime.exec or
  // File.exists on well-known paths.
  hooked.runtimeExec = safeHook(
    'java.lang.Runtime', 'exec', ['java.lang.String'],
    (args, ret) => {
      logJavaHit('Runtime.exec', { command: args[0] });
    }
  );
  hooked.fileExists = safeHook('java.io.File', 'exists', [], function (args, ret) {
    // 'this' isn't accessible cleanly through the generic safeHook args
    // array for an instance method with no args; re-hook directly here
    // for correctness instead of forcing it through safeHook's shape.
  });
  // Direct hook for File.exists so we can read the path off `this`.
  try {
    const FileClass = Java.use('java.io.File');
    FileClass.exists.implementation = function () {
      const ret = this.exists();
      const path = this.getAbsolutePath();
      if (/su$|magisk|xposed|frida/i.test(path)) {
        logJavaHit('File.exists', { path, returned: ret });
      }
      return ret;
    };
    hooked.fileExists = true;
  } catch (e) {
    send({ type: 'java_hook_error', className: 'java.io.File', methodName: 'exists', error: e.toString() });
  }

  // Settings.Secure reads (ANDROID_ID, dev-options flags, etc.) are a
  // common fingerprinting/root-signal source.
  hooked.settingsSecureGetString = safeHook(
    'android.provider.Settings$Secure', 'getString',
    ['android.content.ContentResolver', 'java.lang.String'],
    (args, ret) => {
      logJavaHit('Settings.Secure.getString', { key: args[1], returned: ret });
    }
  );

  // Process/System termination from the Java side — the Java-layer
  // equivalent of the native exit/abort triggers check_function_hunter
  // already watches for.
  hooked.processKillProcess = safeHook('android.os.Process', 'killProcess', ['int'], (args) => {
    logJavaHit('Process.killProcess', { pid: args[0] });
  });
  hooked.systemExit = safeHook('java.lang.System', 'exit', ['int'], (args) => {
    logJavaHit('System.exit', { code: args[0] });
  });

  return hooked;
}

function javaTraceStart() {
  resetJState();
  Java.perform(function () {
    const hooked = armJavaHooks();
    send({ type: 'java_trace_armed', hooked });
  });
}

function javaTraceStop(label) {
  const outPath = `/data/local/tmp/${label}_java.json`;
  try {
    const f = new File(outPath, 'w');
    f.write(JSON.stringify(jstate.hits));
    f.close();
    send({ type: 'java_trace_saved', path: outPath, hitCount: jstate.hits.length });
  } catch (e) {
    send({ type: 'java_trace_save_error', error: e.toString() });
  }
  return { path: outPath, hitCount: jstate.hits.length };
}

rpc.exports = { javaTraceStart, javaTraceStop };
globalThis.javaTraceStart = javaTraceStart;
globalThis.javaTraceStop = javaTraceStop;
