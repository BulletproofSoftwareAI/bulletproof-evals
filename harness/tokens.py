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
  * by_agent and by_phase split the same replies, so each adds up to the total. A phase begins when
    a subagent starts whose description says "Phase N" (only the number is taken over). That subagent
    counts for its phase as a whole. The main session's replies, and a subagent without a number, count
    for the phase that began last before the reply, or before that subagent's first line. Work before the
    first phase, or without a time, is "unmarked"; a build without phases is all "unmarked". So the total is exact, and
    the split by phase is as good as the descriptions.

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
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from runfiles import LOGIN, BadRun, json_lines, read_json, tree_files  # noqa: E402

FIELDS = {
    "input": "input_tokens",
    "output": "output_tokens",
    "cache_read": "cache_read_input_tokens",
    "cache_creation": "cache_creation_input_tokens",
}


UNMARKED = "unmarked"


def agent_of(path: Path, transcripts: Path) -> tuple[str, str | None]:
    """The kind of agent a transcript belongs to, and the phase its description names, if any.
    Only a plain name and a number are taken over, never a session's own words."""
    if "subagents" not in path.relative_to(transcripts).parts:
        return "main", None
    meta = path.with_name(path.name.removesuffix(".jsonl") + ".meta.json")
    told = read_json(meta) if meta.exists() else None
    kind, what = (told.get("agentType"), told.get("description")) if isinstance(told, dict) else (None, None)
    named = re.search(r"\bphase\s{0,3}([0-9]{1,2}(?:\.[0-9])?)(?![.]?[0-9])", what, re.I | re.A) if isinstance(what, str) else None
    return (kind if isinstance(kind, str) and not LOGIN.search(kind) and re.fullmatch(r"[\w:.-]{1,80}", kind) else "unknown",
            f"{float(named[1]):g}" if named else None)


def moment(entry: dict) -> float | None:
    """When a line was written, or None if it does not say so in a usable way."""
    try:
        when = datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
        return when.timestamp() if when.tzinfo else None
    except (AttributeError, KeyError, OverflowError, TypeError, ValueError):
        return None


def count(transcripts: Path) -> dict:
    """All replies of the session and its subagents. A file that cannot be read whole raises BadRun.
    A reply that stands in two transcripts counts once, for the first in order of file name; not seen so far."""
    replies: dict[str, tuple[dict, str, Path, float | None]] = {}
    began: dict[Path, float] = {}
    files = tree_files(transcripts, ".jsonl")
    kinds = {path: agent_of(path, transcripts) for path in files}
    for path in files:
        for entry in json_lines(path):
            when = moment(entry)
            if when is not None:
                began[path] = min(when, began.get(path, when))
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
                replies[key] = (usage, str(message.get("model") or "unknown"), path, when)
    zero = dict.fromkeys([*FIELDS, "total"], 0)
    starts = sorted((began[path], phase) for path, (_kind, phase) in kinds.items() if phase and path in began)

    def phase_of(path: Path, when: float | None) -> str:
        named = kinds[path][1]
        at = began.get(path) if "subagents" in path.relative_to(transcripts).parts else when  # by the file: a subagent can be called "main"
        return named or next((phase for start, phase in reversed(starts) if at is not None and start <= at), UNMARKED)

    totals, by_model, by_phase = dict(zero), {}, {}
    names = [kind for kind, _phase in kinds.values()]
    by_agent = {kind: {"sessions": names.count(kind), **zero} for kind in sorted(set(names))}
    for usage, model, path, when in replies.values():
        phase = by_phase.setdefault(phase_of(path, when), {"replies": 0, **zero})
        phase["replies"] += 1
        for name, field in FIELDS.items():
            for slot in (totals, by_model.setdefault(model, dict(zero)), by_agent[kinds[path][0]], phase):
                slot[name] += int(usage.get(field) or 0)
                slot["total"] += int(usage.get(field) or 0)
    return {**totals, "replies": len(replies), "files": len(files),
            "subagent_files": sum("subagents" in p.parts for p in files), "by_model": by_model, "by_agent": by_agent, "by_phase": by_phase}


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
