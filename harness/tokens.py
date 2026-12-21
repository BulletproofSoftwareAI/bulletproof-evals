#!/usr/bin/env python3
"""Token counts of one benchmark run, from its Claude Code session transcripts.

Method (fixed in PLAN task 7 and used unchanged for both arms):
  * Read every *.jsonl file under the run's copied ~/.claude/projects tree,
    the main session and every subagent transcript (<session>/subagents/*.jsonl).
  * Take each `assistant` entry's message.usage. Claude Code writes one entry per
    content block of a reply and repeats the reply's usage on each, so entries are
    keyed by message.id (falling back to requestId, then the entry uuid) and each
    key is counted once, using its entry with the largest output_tokens.
  * input = input_tokens, output = output_tokens, cache_read =
    cache_read_input_tokens, cache_creation = cache_creation_input_tokens, and
    total = the sum of those four.

The stream-json `result` event's modelUsage is reported beside it as a cross-check;
it is not the source.

Usage: python3 harness/tokens.py TRANSCRIPTS_DIR [--stream STREAM_JSONL]
Prints one JSON object.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

FIELDS = {
    "input": "input_tokens",
    "output": "output_tokens",
    "cache_read": "cache_read_input_tokens",
    "cache_creation": "cache_creation_input_tokens",
}


def count(transcripts: Path) -> dict:
    replies: dict[str, tuple[dict, str]] = {}
    # Never follow a link the builder may have planted in its transcripts directory.
    files = sorted(Path(d) / f for d, _dirs, names in os.walk(transcripts, followlinks=False)
                   for f in names if f.endswith(".jsonl")
                   and not os.path.islink(os.path.join(d, f)) and os.path.isfile(os.path.join(d, f)))
    bad = 0
    for path in files:
        for line in path.read_text(errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if entry.get("type") != "assistant":
                continue
            message = entry.get("message") or {}
            usage = message.get("usage")
            if not isinstance(usage, dict):
                continue
            key = message.get("id") or entry.get("requestId") or entry.get("uuid")
            if not key:
                continue
            model = message.get("model") or "unknown"
            held = replies.get(key)
            if held is None or (usage.get("output_tokens") or 0) > (held[0].get("output_tokens") or 0):
                replies[key] = (usage, model)
    totals = {name: 0 for name in FIELDS}
    by_model: dict[str, dict[str, int]] = {}
    for usage, model in replies.values():
        slot = by_model.setdefault(model, {name: 0 for name in FIELDS})
        for name, field in FIELDS.items():
            value = int(usage.get(field) or 0)
            totals[name] += value
            slot[name] += value
    totals["total"] = sum(totals[name] for name in FIELDS)
    return {
        **totals,
        "replies": len(replies),
        "files": len(files),
        "subagent_files": sum("subagents" in p.parts for p in files),
        "unparsed_lines": bad,
        "by_model": by_model,
    }


def stream_result(stream: Path) -> dict | None:
    """The last `result` event of a stream-json log, trimmed to its usage fields."""
    last = None
    for line in stream.read_text(errors="replace").splitlines():
        if '"type":"result"' not in line.replace(" ", ""):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "result":
            last = event
    if last is None:
        return None
    return {
        "subtype": last.get("subtype"),
        "is_error": last.get("is_error"),
        "num_turns": last.get("num_turns"),
        "duration_ms": last.get("duration_ms"),
        "usage": last.get("usage"),
        "modelUsage": last.get("modelUsage"),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("transcripts", type=Path)
    ap.add_argument("--stream", type=Path)
    a = ap.parse_args()
    if not a.transcripts.is_dir():
        ap.error(f"not a directory: {a.transcripts}")
    out = count(a.transcripts)
    if a.stream:
        out["stream_result"] = stream_result(a.stream)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
