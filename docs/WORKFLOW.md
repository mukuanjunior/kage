# Kage — full workflow and module reference

A reusable, three-step methodology + Frida tooling for analyzing how a
Runtime Application Self-Protection (RASP) mechanism detects tampering,
and where its checks live — intended for authorized security research on
apps you are permitted to test (your own app, or an engagement you're
contracted for).

This toolkit does not target, name, or encode anything specific to any
single RASP vendor or product. Each module implements one step of the
generic workflow and works purely off observable runtime behavior
(syscalls, process tree, control flow) — which is what makes it reusable
across different RASP implementations rather than tied to one.

## The workflow

```
          ┌─────────────────────────┐
          │ 1. core/watcher_hunter.js    │   Is there a separate child/watcher
          │    (find the origin)    │   process doing the detection?
          └────────────┬────────────┘
                        │
              found? ───┼─── not found?
                        │
     (handle watcher    ▼
      process itself,  ┌─────────────────────────┐
      case-specific)   │ 2. core/attach_safety_check.js│  In-process check.
                        │    (safe-attach check)  │  What traps (self-ptrace,
                        └────────────┬────────────┘  /proc/self reads, timing)
                                     │                should I expect before
                                     ▼                instrumenting further?
                        ┌─────────────────────────┐
                        │ 3. check_function_hunter│  Where's the actual
                        │    .js + core/pattern_scan.py│  compare-and-branch-to-
                        │    (find the NOP point) │  exit logic worth
                        └─────────────────────────┘  reviewing/patching?
```

## Step 1 — `core/watcher_hunter.js`

Hooks `fork`/`vfork`/`clone`/`posix_spawn` in the target process and
cross-references `/proc/<pid>/task/<pid>/children` to see what actually
spawned. Ranks resulting child processes/spawn call sites by how likely
they are to be a deliberate watcher (origin not in common framework
libs) vs. ordinary platform plumbing.

```
frida -U -f <package> -l core/watcher_hunter.js --no-pause
> watchStart()
... drive the app through its normal flow ...
> watchReport()
```

If this turns up a real watcher process, the generic workflow forks: now
you're analyzing a second process, and the same three-step approach
(Stalker-trace it, find its own checks) applies recursively to it.

## Step 2 — `core/attach_safety_check.js`

If no watcher was found, the check is in-process. Before layering on
more instrumentation (which is itself detectable), this hooks the
handful of common generic traps so you know what you're walking into:
self-`ptrace(PTRACE_TRACEME)`, reads of `/proc/self/status`/`maps`/`stat`,
and a coarse timing-probe heuristic. Observe-only by default.

```
frida -U -f <package> -l core/attach_safety_check.js --no-pause
> safetyStart()
> safetyReport()
```

## Step 3 — `core/check_function_hunter.js` + `core/pattern_scan.py`

The core "where do I NOP" problem. `core/check_function_hunter.js` uses
Frida Stalker to record the basic-block trail each thread executed
right before a trigger (`exit`/`abort`/`raise`/`kill`) fires, and scores
blocks that show up specifically around detected runs. `core/pattern_scan.py`
takes those ranked candidates plus the extracted `.so` and flags which
ones sit near a classic compare-then-conditional-branch shape — raising
confidence without claiming certainty.

```
frida -U -f <package> -l core/check_function_hunter.js --no-pause
> huntStart()
... trigger the detection path ...
> huntReport()

python3 core/pattern_scan.py --so libtarget.so --report hunt_report.json
```

## v2 enhancements — closing two blind spots in the v1 workflow

The v1 workflow above is the fast path: symbol hooks + trigger-based
trace scoring. It's quick, but it has two documented blind spots. These
two modules don't replace v1 — they're the deeper fallback for when v1
comes back empty because the RASP is engineered around exactly these
gaps.

### Blind spot A: direct syscalls bypass symbol hooking

`core/watcher_hunter.js` and `core/attach_safety_check.js` hook `fork`/`clone`/
`ptrace`/etc. by resolving their libc symbol and attaching to it. A RASP
that issues the equivalent syscall directly via an `svc` instruction —
skipping the libc wrapper entirely — is invisible to that hook. This is
a documented evasion, not a hypothetical.

`enhancements/syscall_watch.js` instruments at the instruction level instead: it
scans every Stalker-compiled block for `svc` instructions and reads the
syscall number straight out of the `x8` register at that point, so it
catches the syscall regardless of how it was invoked.

```
frida -U -f <package> -l enhancements/syscall_watch.js --no-pause
> syscallWatchStart()
... drive the app through the flow you're analyzing ...
> syscallWatchReport()
```

(arm64-only as written — `SYSCALL_TABLE` is the AArch64 numbering;
extend it for other ABIs.)

### Blind spot B: not every detection ends in a crash

`core/check_function_hunter.js` only fires on `exit`/`abort`/`raise`/`kill`.
Plenty of real RASP responses don't crash the app at all — they flag
state silently, degrade a feature, or just report to a backend while
the app keeps running normally. A trigger-based hunter never sees any
of that.

`enhancements/trace_recorder.js` + `enhancements/trace_diff.py` drop the trigger assumption
entirely. Record a full ordered block trail for the same scenario twice
— once clean, once with whatever tampering you're testing against
already active — and diff the two. The first point the sequences
diverge is the check, whether or not it ends in a crash.

```
# run 1, nothing extra attached
frida -U -f <package> -l enhancements/trace_recorder.js --no-pause
> recordStart()
... run the scenario ...
> recordStop("clean")

# run 2, same scenario, with your test condition active
frida -U -f <package> -l enhancements/trace_recorder.js --no-pause
> recordStart()
... same scenario ...
> recordStop("tampered")

adb pull /data/local/tmp/clean_trace.json
adb pull /data/local/tmp/tampered_trace.json
python3 enhancements/trace_diff.py --clean clean_trace.json --tampered tampered_trace.json
```

**Known limitation, stated plainly rather than glossed over:** the
recorder is itself Frida-based, so a RASP that detects "is Stalker
active" at all will show up in *both* recordings and won't appear as a
diff. This method finds the delta introduced by whatever you vary
*between* the two runs — it is not a way to make Frida itself invisible.

## v3 — cross-layer correlation (a genuinely new axis, not just more signatures)

v1 and the two v2 modules above are all native-layer-only. Adding more
syscalls to `enhancements/syscall_watch.js`'s table, or more trigger symbols to
`core/check_function_hunter.js`, is useful completeness work, but it isn't a
new capability — it's the same signature-coverage model every other
tool we reviewed already uses (more entries in a list).

What none of the prior art reviewed for this project does — not
akane-injector, not the `bryanshake/android-pentesting-skill` repo, not
the MASTG/Just Mobile Security write-ups — is correlate the Java/ART
layer and the native layer on one timeline. They each analyze one layer
in isolation. On Android specifically that's a real gap: RASP checks are
routinely *split* across both layers (a cheap root/debugger signal read
in Java, fed into a native function that decides how to react), and a
single-layer tool only ever sees half the story.

`enhancements/java_trace_hook.js` hooks the common Java-side check surface
(`Debug.isDebuggerConnected`, `PackageManager` lookups, root-path
`File.exists` probes, `Settings.Secure` reads, `Runtime.exec`,
`Process.killProcess`/`System.exit`) and timestamps every call.
`enhancements/trace_recorder.js` now also writes a sparse block-index→timestamp map
alongside the block trail. `enhancements/correlate_layers.py` takes a native
divergence point from `enhancements/trace_diff.py` and reports which Java-layer
calls happened in the window just before it — surfacing the likely
Java-to-native handoff point instead of leaving you to manually
eyeball two separate logs.

```
# same tampered run, both agents loaded together
frida -U -f <package> -l enhancements/trace_recorder.js -l enhancements/java_trace_hook.js --no-pause
> recordStart()
> javaTraceStart()
... drive the scenario ...
> recordStop("tampered")
> javaTraceStop("tampered")

adb pull /data/local/tmp/tampered_trace.json
adb pull /data/local/tmp/tampered_java.json

# after running enhancements/trace_diff.py against a clean recording to get
# divergence_index:
python3 enhancements/correlate_layers.py --native-trace tampered_trace.json \
    --java-trace tampered_java.json --divergence-index <N> --window-ms 500
```

This is a temporal-proximity heuristic, not a data-flow proof — it
tells you where to look first, not a guarantee that the Java call and
the native branch are actually connected. Confirm the real link by
reading the code at both points. Stated as a limitation up front rather
than oversold, this is still the one piece of this toolkit that answers
a question none of the reviewed prior art can: not just "where's the
native check" or "where's the Java check," but "which one is feeding
the other."

## v4 — evidence-gated reactive patching (combining discovery with live patching)

Two approaches exist for actually applying a NOP, and each has a
real weakness the other doesn't:

- **Reactive, exception-driven patching** (catch a crash via an
  exception handler, check if the faulting address is "safe," patch it,
  resume) is documented prior art — Synacktiv presented exactly this
  against a banking app's jailbreak detection at Pass The Salt 2021 and
  sthack 2021, and open-source projects like
  DynamicCodeMonitorAndReplace-pipeline implement the same pattern. Its
  weakness: the safe/dangerous decision is a **hand-tuned static list**
  of library paths, built by trial and error against one specific
  target, that doesn't transfer to a new app.
- **Predictive discovery** (`enhancements/trace_recorder.js` + `enhancements/trace_diff.py` from
  v2/v3 above) produces a ranked, evidence-backed candidate list
  without needing a crash — but it never acts on that list. A human has
  to take the output and manually decide what to patch.

`enhancements/adaptive_nop_loop.js` combines them: it uses the differential trace
data itself as the safe/dangerous decision for the reactive patcher,
instead of a manually curated path list.

- A block seen in **both** the clean and tampered baseline trace is
  common runtime code by definition (it ran the same way regardless of
  tampering) — never patched, regardless of which library it's in.
- A block flagged by `enhancements/trace_diff.py` as tampered-only (a genuine
  divergence candidate) is patched — this is exactly the evidence the
  discovery phase exists to produce.
- A block with no discovery evidence either way falls back to the
  original static library blocklist as a conservative default.

```
# 1. Run the discovery pass first (v2/v3 above) to get a clean trace
#    and a tampered-only candidate list.
# 2. Then:
frida -U -f <package> -l enhancements/adaptive_nop_loop.js --no-pause
> loadCandidates("/data/local/tmp/candidates.json")
> loadBaseline("/data/local/tmp/clean_trace.json")
> adaptiveNopStart()
... let the app run ...
> adaptiveNopReport()
```

**Trade-off, stated plainly:** evidence from the trace diff takes
priority over the static blocklist — so a block the discovery phase
flagged as tampered-only WILL be patched even if it happens to sit
inside a library on the "dangerous" list (e.g. `libart.so`). That's a
deliberate choice (empirical divergence evidence is stronger signal
than a generic per-library heuristic), but it is still a real risk:
patching inside core runtime libraries can crash the process regardless
of why the block was flagged. The hard patch limit exists specifically
to bound the blast radius of that risk, not to make it zero.

**Why this combination specifically is worth claiming as novel,** more
than either half alone: v1–v3 of this toolkit are discovery without
action; the v26-style reactive patcher is action without
target-specific discovery. We couldn't find prior art that closes this
loop — using differential-trace evidence to make the live-patch
safety decision automatically, per target, instead of requiring manual
blocklist tuning each time.

## Validating "universal" claims

A single successful case study (one app, one RASP build) shows the
workflow *worked once*. To credibly claim the methodology generalizes:

1. Repeat the full three-step pass on at least one more app that uses a
   **different** RASP implementation/vendor than the first case study.
2. Record, for each step, how much it narrowed the search (e.g. "Step 3
   took the .so from N instructions down to M ranked candidates, and the
   real check was in the top K").
3. Where a step fails to generalize (e.g. a RASP with no separate
   process ever, or one whose exit path doesn't go through a hookable
   libc symbol), document that as a known limitation rather than
   silently dropping it — reviewers trust methodology write-ups more
   when limitations are stated plainly.

## Responsible use / disclosure notes

- Only run this against apps/environments you are authorized to test.
- If a case study involves a specific commercial product (rather than a
  generic test app you built yourself), check with the vendor or your
  engagement's disclosure terms before naming that product or
  publishing details specific enough to reproduce a bypass against it.
  The methodology itself (these three steps, in the abstract) is safe to
  teach; a step-by-step walkthrough against one named commercial
  product's current detection logic is a different kind of disclosure
  and should go through the vendor first.
