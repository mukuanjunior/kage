#!/usr/bin/env python3
"""
ai_summarize.py

Takes the output of a rasp_session.py run (or any trace_diff.py /
correlate_layers.py result) and asks a language model to explain it in
plain language: what the candidates are, why they were flagged, which
ones look most worth your attention first.

This is an EXPLAIN step, not a decide-and-act step. It never calls
adaptive_nop_loop.js, never writes to a device, and never produces
anything claiming to be a final verdict — the output is a markdown
report meant to help YOU review faster, with every claim traceable back
to the actual discovery data it was given. The model doesn't see "is
this authorized" as something it can answer, because it isn't — that's
on you, before you even run rasp_session.py in the first place.

Model-agnostic on purpose: this calls whatever OpenAI-compatible chat
completion endpoint you configure (local or hosted, any model). Point
it at your own setup — set OPENAI_BASE_URL / OPENAI_API_KEY / the
--model flag however your provider expects. This script has no opinion
on which model you use and doesn't pick one for you.

Usage:
    python3 ai_summarize.py --session sessions/com.example.app_171234 \
        --model your-model-name --base-url http://localhost:1234/v1
"""
import argparse
import json
import os
import sys
from pathlib import Path

try:
    import requests
except ImportError:
    sys.exit("Missing dependency: pip install requests --break-system-packages")

SYSTEM_PROMPT = """You are assisting a security researcher in reviewing \
the output of Android RASP-discovery tooling they ran against an app \
they state they are authorized to test. Your job is ONLY to explain \
and summarize the data you are given, in plain language:
- what each flagged candidate is (module, block/offset, why it was flagged)
- which candidates look most worth manual review first, and why, based \
  strictly on the evidence present in the data (recurrence, proximity \
  to a divergence point, Java/native correlation)
- any patterns across modules worth the researcher's attention

Do not recommend patching, bypassing, or disabling anything. Do not \
state or imply that any candidate is confirmed to be a RASP check — \
only that the data flags it as worth manual review, and why. If the \
data is ambiguous or insufficient to say something, say that plainly \
instead of guessing. You are not making the decision; you are helping \
a human read faster."""


def load_session_data(session_dir):
    session_dir = Path(session_dir)
    data = {}
    for f in sorted(session_dir.glob("*_result.json")):
        try:
            data[f.stem] = json.loads(f.read_text())
        except Exception as e:
            data[f.stem] = {"_load_error": str(e)}
    for f in sorted(session_dir.glob("*.json")):
        if f.stem not in data:
            try:
                data[f.stem] = json.loads(f.read_text())
            except Exception:
                pass
    return data


def call_model(base_url, api_key, model, session_data):
    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    user_content = (
        "Here is the discovery session data (JSON, truncated if very "
        "large). Summarize it as instructed.\n\n"
        + json.dumps(session_data, indent=2)[:60000]
    )

    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_content},
        ],
        "temperature": 0.2,
    }

    resp = requests.post(url, headers=headers, json=body, timeout=120)
    resp.raise_for_status()
    result = resp.json()
    return result["choices"][0]["message"]["content"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", required=True, help="Path to a rasp_session.py session folder")
    ap.add_argument("--model", default=os.environ.get("RASP_AI_MODEL"),
                     help="Model name for your endpoint (or set RASP_AI_MODEL)")
    ap.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
                     help="OpenAI-compatible base URL (or set OPENAI_BASE_URL)")
    ap.add_argument("--api-key", default=os.environ.get("OPENAI_API_KEY"),
                     help="API key, if your endpoint needs one (or set OPENAI_API_KEY)")
    args = ap.parse_args()

    if not args.model:
        sys.exit("No model specified. Pass --model or set RASP_AI_MODEL to whatever your endpoint expects.")

    session_data = load_session_data(args.session)
    if not session_data:
        sys.exit(f"No *_result.json or *.json files found under {args.session}")

    print(f"Summarizing {len(session_data)} data file(s) from {args.session}...")
    summary = call_model(args.base_url, args.api_key, args.model, session_data)

    out_path = Path(args.session) / "ai_summary.md"
    out_path.write_text(
        "# AI-assisted review summary\n\n"
        "**This is an advisory summary only — nothing here has been "
        "patched or applied. Review before acting on anything below.**\n\n"
        + summary
    )
    print(f"\nWritten to {out_path}")
    print("Review it yourself before deciding what, if anything, to patch.")


if __name__ == "__main__":
    main()
