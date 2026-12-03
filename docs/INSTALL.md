# Installing Kage

Two machines are involved: your **analysis machine** (where Kage's
Python/Node tooling runs) and a **rooted Android device or emulator**
(where `frida-server` runs and the target app lives).

## 1. Analysis machine

### Requirements
- Python 3.9+
- Node.js (only needed if you want to syntax-check the `.js` modules
  yourself — not required to run them, Frida interprets them directly)
- `adb` on your `PATH` (comes with Android Platform Tools)

### Install

```bash
git clone https://github.com/<your-username>/kage.git
cd kage
pip install -r requirements.txt --break-system-packages
```

`requirements.txt` installs:
- `frida` + `frida-tools` — talks to `frida-server` on the device
- `capstone` — used by `core/pattern_scan.py` for disassembly
- `requests` — used by `cli/ai_summarize.py` to call a model endpoint

Verify Frida can see your toolchain:

```bash
frida --version
```

## 2. Android device / emulator

You need **root** and a **matching `frida-server` binary** for the
device's architecture and Android version.

1. Download the `frida-server` release matching your installed
   `frida` Python package version from
   https://github.com/frida/frida/releases (pick the
   `frida-server-<version>-android-<arch>.xz` asset — `arm64` for most
   modern devices).
2. Push and run it:

   ```bash
   adb push frida-server-<version>-android-arm64 /data/local/tmp/frida-server
   adb shell "chmod 755 /data/local/tmp/frida-server"
   adb shell "su -c /data/local/tmp/frida-server &"
   ```

3. Confirm it's reachable:

   ```bash
   frida-ps -U
   ```

   If this lists running processes on the device, you're set.

## 3. Verify the target app is reachable

```bash
frida-ps -U | grep <your target's package name>
```

If it's not running yet, Kage spawns it for you — you don't need to
have it open first.

## 4. Sanity-check a module manually (optional)

Before using the orchestrated CLI, it's worth running one module by
hand once so you understand what it does:

```bash
frida -U -f <package> -l core/watcher_hunter.js --no-pause
> watchStart()
... use the app for a bit ...
> watchReport()
```

If you see `watch_armed` and then `watch_report` messages, your setup
is working end to end.

## 5. Run a full session

```bash
python3 cli/rasp_session.py
```

Follow the prompts. Output lands in `sessions/<package>_<timestamp>/`.

## Troubleshooting

- **`frida.ServerNotRunningError`** — `frida-server` isn't running on
  the device, or your Python `frida` version doesn't match the
  `frida-server` binary version. They must match exactly.
- **`adb: no devices/emulators found`** — check `adb devices`; enable
  USB debugging, or for an emulator confirm it's actually booted.
- **Hooks silently not firing** — some targets use obfuscation or
  anti-Frida measures that interfere with early attach. Try `-f`
  (spawn) rather than attaching to an already-running process, and see
  `core/attach_safety_check.js` for what common traps to expect.
- **`capstone` import error in `pattern_scan.py`** — re-run
  `pip install capstone --break-system-packages`; some environments
  need the `--break-system-packages` flag even if the main install
  already succeeded.
