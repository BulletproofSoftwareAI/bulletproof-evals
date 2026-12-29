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
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from runfiles import LOGIN, BadRun, json_lines, read_json, tree_files  # noqa: E402

FIELDS = {
    "input": "input_tokens",
    "output": "output_tokens",
    "cache_read": "cache_read_input_tokens",
    "cache_creation": "cache_creation_input_tokens",
}


def agent_of(path: Path) -> str:
    """The kind of agent a transcript belongs to. Only a plain name is taken over, never a session's own words."""
    if "subagents" not in path.parts:
        return "main"
    meta = path.with_name(path.name.removesuffix(".jsonl") + ".meta.json")
    told = read_json(meta) if meta.exists() else None
    kind = told.get("agentType") if isinstance(told, dict) else None
    return kind if isinstance(kind, str) and not LOGIN.search(kind) and re.fullmatch(r"[\w:.-]{1,80}", kind) else "unknown"


def count(transcripts: Path) -> dict:
    """All replies of the session and its subagents. A file that cannot be read whole raises BadRun.
    A reply that stands in two transcripts counts once, for the first in order of file name; not seen so far."""
    replies: dict[str, tuple[dict, str, str]] = {}
    files = tree_files(transcripts, ".jsonl")
    kinds = {path: agent_of(path) for path in files}
    for path in files:
        for entry in json_lines(path):
            message = entry.get("message")
            if entry.get("type") != "assistant" or (isinstance(message, dict) and message.get("usage") is None):
                continue
            usage = message.get("usage") if isinstance(message, dict) else None
            key = isinstance(message, dict) and (message.get("id") or entry.get("requestId") or entry.get("uuid"))
            if not isinstance(usage, dict) or not key or not isinstance(key, str) or not all(
                    usage.get(f) is None or (type(usage[f]) is int and usage[f] >= 0) for f in FIELDS.values()):
                raise BadRun(f"{path}: a reply has no id or a malformed token count")
            held = replies.get(key)
            if held is None or (usage.get("output_tokens") or 0) > (held[0].get("output_tokens") or 0):
                replies[key] = (usage, str(message.get("model") or "unknown"), kinds[path])
    zero = dict.fromkeys([*FIELDS, "total"], 0)
    totals, by_model = dict(zero), {}
    by_agent = {kind: {"sessions": list(kinds.values()).count(kind), **zero} for kind in sorted(set(kinds.values()))}
    for usage, model, kind in replies.values():
        for name, field in FIELDS.items():
            for slot in (totals, by_model.setdefault(model, dict(zero)), by_agent[kind]):
                slot[name] += int(usage.get(field) or 0)
                slot["total"] += int(usage.get(field) or 0)
    return {**totals, "replies": len(replies), "files": len(files),
            "subagent_files": sum("subagents" in p.parts for p in files), "by_model": by_model, "by_agent": by_agent}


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
