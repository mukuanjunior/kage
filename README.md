# Kage

![Kage banner](assets/kage_banner.png)

**Signature-less RASP discovery for Android.** A Frida-based toolkit for
finding where a RASP's checks live and how they're structured — without
needing a database of known RASP products first.

Most public write-ups on bypassing Android RASP are tied to one
specific product. Once that check changes, the write-up is dead. Kage
is a different kind of thing: a reusable *discovery* workflow, not a
bypass for one target.

## What makes this different

- **No signature database.** Works from runtime behavior — process
  spawns, raw syscalls, control-flow divergence — not a lookup table of
  known RASP SDKs.
- **Doesn't need a crash.** Diffs full execution traces between a clean
  and a tampered run, so it also catches checks that respond silently
  (flagging state, reporting to a backend) instead of crashing.
- **Correlates the Java/ART layer with the native layer.** Android RASP
  checks are often split across both. Kage puts them on one timeline
  instead of analyzing each in isolation.
- **Evidence-gated live patching.** Combines the discovery data with a
  reactive exception-driven patcher, so the safe-to-patch decision comes
  from what was actually observed on this target — not a hand-tuned
  static blocklist.

Full technical breakdown of each module, what's genuinely new vs. what
builds on documented prior art: [`docs/WORKFLOW.md`](docs/WORKFLOW.md).

## Install

See [`docs/INSTALL.md`](docs/INSTALL.md) for full setup. Quick version:

```bash
git clone https://github.com/<your-username>/kage.git
cd kage
pip install -r requirements.txt --break-system-packages
```

You'll also need [Frida](https://frida.re) set up on your analysis
machine and `frida-server` running on a rooted Android device or
emulator.

## Usage

```bash
python3 cli/rasp_session.py
Enter app package name: com.example.targetapp
Modules to run (comma-separated: watcher,safety,syscall,trace,java,hunter) [default: all]:
```

This runs the discovery modules in order and saves everything to
`sessions/<package>_<timestamp>/`. Nothing is patched during this step
— it only observes.

Optionally summarize the session with a model of your choice:

```bash
python3 cli/ai_summarize.py --session sessions/com.example.targetapp_171234 \
    --model <your-model> --base-url <your-endpoint>
```

Review the output. Only then, if you decide to, load candidates into
the evidence-gated patcher:

```bash
frida -U -f com.example.targetapp -l enhancements/adaptive_nop_loop.js --no-pause
> loadCandidates("/data/local/tmp/candidates.json")
> loadBaseline("/data/local/tmp/clean_trace.json")
> adaptiveNopStart()
```

## Project layout

```
core/            Steps 1-3: process/attach checks, trigger-based NOP hunting
enhancements/    Steps 4-5: syscall-level interception, trace diffing,
                 cross-layer correlation, evidence-gated patching
cli/             Session orchestrator + optional AI-assisted summary
docs/            Full workflow writeup, install guide, methodology notes
assets/          Banner / diagram
```

## Honesty about novelty

The individual low-level techniques here — hooking syscalls, Stalker
tracing, NOP patching via exception handlers — are not new. They're
documented in OWASP MASTG and have prior art from public security
research (e.g. Synacktiv's 2021 talks on exception-driven patching).
What Kage adds is the combination: signature-less, trigger-agnostic,
cross-layer discovery feeding directly into an evidence-gated patcher,
packaged as one reusable workflow. See `docs/WORKFLOW.md` for the
specific, non-overclaimed breakdown of what's genuinely new vs. what
builds on existing work.

## Responsible use

For authorized security research only — your own apps, or engagements
you're contracted for. If your research involves a third-party
product, check disclosure terms with the vendor before publishing
details specific enough to reproduce a bypass against it. The
methodology here is meant to be taught generically; a named product's
current detection logic is a different kind of disclosure.

## License

MIT — see [LICENSE](LICENSE).
