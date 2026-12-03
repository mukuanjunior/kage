#!/usr/bin/env python3
"""
rasp_session.py

Usability wrapper around the toolkit's modules. Does NOT add any new
analysis capability — it just removes the manual "open frida REPL, type
the right function name, copy the file off the device" steps between
each module, and keeps every run's output organized by session.

This orchestrates the DISCOVERY modules only (watcher_hunter,
attach_safety_check, syscall_watch, trace_recorder, java_trace_hook,
check_function_hunter). It deliberately does NOT drive
adaptive_nop_loop.js automatically — loading candidates and deciding
to actually patch a live process stays a manual, explicit step you run
yourself after reviewing what this produces. That's not a missing
feature; it's the point where a human is supposed to look at the
output before anything gets patched.

Requires: pip install frida frida-tools --break-system-packages

Usage:
    python3 rasp_session.py
    (prompts for the device, package name, and which modules to run)

Or non-interactively:
    python3 rasp_session.py --package com.example.app --device usb \
        --modules watcher,syscall,java,trace
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

try:
    import frida
except ImportError:
    sys.exit("Missing dependency: pip install frida frida-tools --break-system-packages")

SCRIPT_DIR = Path(__file__).resolve().parent.parent
MODULE_FILES = {
    "watcher": "watcher_hunter.js",
    "safety": "attach_safety_check.js",
    "syscall": "syscall_watch.js",
    "trace": "trace_recorder.js",
    "java": "java_trace_hook.js",
    "hunter": "check_function_hunter.js",
}


def prompt(text, default=None):
    suffix = f" [{default}]" if default else ""
    val = input(f"{text}{suffix}: ").strip()
    return val or default


def pick_device(device_arg):
    mgr = frida.get_device_manager()
    devices = mgr.enumerate_devices()
    usable = [d for d in devices if d.type in ("usb", "tether")]
    if device_arg:
        for d in usable:
            if d.id == device_arg:
                return d
        sys.exit(f"Device '{device_arg}' not found among: {[d.id for d in usable]}")
    if not usable:
        sys.exit("No USB/tethered device found. Is the device connected and frida-server running?")
    if len(usable) == 1:
        return usable[0]
    print("Multiple devices found:")
    for i, d in enumerate(usable):
        print(f"  [{i}] {d.name} ({d.id})")
    idx = int(prompt("Pick a device index", "0"))
    return usable[idx]


def load_script(session, path, on_message):
    with open(path, "r") as f:
        src = f.read()
    script = session.create_script(src)
    script.on("message", on_message)
    script.load()
    return script


def make_message_logger(label, session_dir):
    log_path = session_dir / f"{label}_messages.jsonl"
    f = open(log_path, "a")

    def on_message(message, data):
        if message["type"] == "send":
            payload = message["payload"]
            f.write(json.dumps(payload) + "\n")
            f.flush()
            kind = payload.get("type", "?")
            print(f"  [{label}] {kind}")
        elif message["type"] == "error":
            print(f"  [{label}] ERROR: {message.get('description')}")
            f.write(json.dumps({"type": "script_error", "detail": message}) + "\n")
            f.flush()

    return on_message, log_path


def pull_file(device, package, remote_path, local_path):
    """adb pull is simplest for /data/local/tmp outputs; falls back to
    a message if adb isn't available or the device isn't a USB/adb one."""
    try:
        subprocess.run(
            ["adb", "pull", remote_path, str(local_path)],
            check=True, capture_output=True, text=True,
        )
        return True
    except Exception as e:
        print(f"  [warn] could not adb pull {remote_path}: {e}")
        return False


def run_module(label, device, pid, session_dir, duration_s):
    script_path = SCRIPT_DIR / MODULE_FILES[label]
    if not script_path.exists():
        print(f"  [skip] {label}: {script_path} not found")
        return
    print(f"-> running {label} ({script_path.name}) for {duration_s}s")
    session = device.attach(pid)
    on_message, log_path = make_message_logger(label, session_dir)
    script = load_script(session, script_path, on_message)

    start_fn = {
        "watcher": "watchStart", "safety": "safetyStart",
        "syscall": "syscallWatchStart", "trace": "recordStart",
        "java": "javaTraceStart", "hunter": "huntStart",
    }[label]
    stop_fn = {
        "watcher": "watchReport", "safety": "safetyReport",
        "syscall": "syscallWatchReport", "trace": "recordStop",
        "java": "javaTraceStop", "hunter": "huntReport",
    }[label]

    try:
        getattr(script.exports_sync, start_fn)()
    except Exception as e:
        print(f"  [error] {label} start failed: {e}")
        session.detach()
        return

    time.sleep(duration_s)

    try:
        if label in ("trace", "java"):
            result = getattr(script.exports_sync, stop_fn)(label)
        else:
            result = getattr(script.exports_sync, stop_fn)()
        with open(session_dir / f"{label}_result.json", "w") as f:
            json.dump(result, f, indent=2, default=str)
    except Exception as e:
        print(f"  [error] {label} stop failed: {e}")

    session.detach()
    print(f"  [done] {label}, log: {log_path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--package", help="Target app package name")
    ap.add_argument("--device", help="Device id (default: auto-pick if only one)")
    ap.add_argument("--modules", help="Comma-separated: watcher,safety,syscall,trace,java,hunter (default: all)")
    ap.add_argument("--duration", type=int, default=20,
                     help="Seconds to let each module observe before stopping it")
    args = ap.parse_args()

    package = args.package or prompt("Enter app package name")
    if not package:
        sys.exit("Package name is required.")

    modules_str = args.modules or prompt(
        "Modules to run (comma-separated: watcher,safety,syscall,trace,java,hunter)",
        "watcher,safety,syscall,trace,java,hunter",
    )
    modules = [m.strip() for m in modules_str.split(",") if m.strip()]
    for m in modules:
        if m not in MODULE_FILES:
            sys.exit(f"Unknown module '{m}'. Valid: {list(MODULE_FILES)}")

    device = pick_device(args.device)
    print(f"Using device: {device.name} ({device.id})")

    session_dir = Path("sessions") / f"{package}_{int(time.time())}"
    session_dir.mkdir(parents=True, exist_ok=True)
    print(f"Session output: {session_dir}")

    print(f"Spawning {package}...")
    pid = device.spawn([package])
    device.resume(pid)
    time.sleep(1)  # let the process get past the earliest init before attaching

    for m in modules:
        run_module(m, device, pid, session_dir, args.duration)
        # pull any on-device artifact this module may have written
        for pattern in (f"{m}_trace.json", f"clean_java.json", f"tampered_java.json",
                         "clean_trace.json", "tampered_trace.json"):
            pull_file(device, package, f"/data/local/tmp/{pattern}", session_dir / pattern)

    print(f"\nAll requested modules finished. Review {session_dir} before doing anything else.")
    print("Nothing in this session was patched — this script only observes.")


if __name__ == "__main__":
    main()
