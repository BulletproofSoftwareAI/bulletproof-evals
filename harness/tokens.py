#!/usr/bin/env python3
"""Token counts of one benchmark run, from its Claude Code session transcripts.

Method (fixed in PLAN task 7 and used unchanged for both arms):
  * Read every *.jsonl file under the run's copied ~/.claude/projects tree,
    the main session and every subagent transcript (<session>/subagents/*.jsonl).
  * Take each `assistant` entry's message.usage. Claude Code writes one entry per
    content block of a reply and repeats the reply's usage on each, so entries are
    keyed by message.id (falling back to requestId, then the entry uuid) and each
    key is counted once, using its entry with the largest output_tokens.
  * Each reply belongs to the transcript it was counted from, so the per-agent rows add up
    to the total. A subagent's type and description are those of its own dispatch, from the
    .meta.json beside its transcript.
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


class BadTranscripts(ValueError):
    """The transcripts cannot be counted; a guess or a zero would be a wrong total."""


def _agent(path: Path, main: bool) -> dict:
    """Who a transcript belongs to. The builder could write these files: read as data only."""
    if main:
        return {"agent": path.stem, "type": "main", "description": None}
    side, meta = path.with_suffix(".meta.json"), {}
    if side.is_file() and not side.is_symlink():
        try:
            meta = json.loads(side.read_text(errors="replace"))
        except (OSError, ValueError, RecursionError):
            pass
    kind, what = (v if isinstance(v, str) else None for v in (
        meta.get(k) if isinstance(meta, dict) else None for k in ("agentType", "description")))
    return {"agent": path.stem, "type": f"subagent: {kind}"[:200] if kind else "subagent: unknown",
            "description": what[:200] if what else None}


def _replies(path: Path, name: str):
    """(id, model, sizes) of each reply entry. A line that cannot be read in full stops the count."""
    n = 0
    try:
        for n, line in enumerate(path.read_bytes().split(b"\n"), 1):
            entry = json.loads(line.decode()) if line.strip() else {}
            if entry.get("type") != "assistant":
                continue
            message = entry["message"]
            key = message.get("id") or entry.get("requestId") or entry.get("uuid")
            model, usage = message.get("model") or "unknown", message["usage"]
            sizes = {k: 0 if k.startswith("cache") and usage.get(f) is None else usage[f] for k, f in FIELDS.items()}
            if not (key and isinstance(key, str) and isinstance(model, str)
                    and all(type(size) is int and size >= 0 for size in sizes.values())):
                raise ValueError("a reply's id, model or token count is not usable")
            yield key, model, sizes
    except Exception as exc:  # the builder wrote it, so anything can be wrong with it
        raise BadTranscripts(f"{name}, line {n}: {type(exc).__name__}: {exc}"[:300]) from exc


def count(transcripts: Path) -> dict:
    replies: dict[str, tuple[dict, str, Path]] = {}
    # Never follow a link the builder may have planted in its transcripts directory.
    files = sorted(Path(d) / f for d, _dirs, names in os.walk(transcripts, followlinks=False)
                   for f in names if f.endswith(".jsonl")
                   and not os.path.islink(os.path.join(d, f)) and os.path.isfile(os.path.join(d, f)))
    subs = {p for p in files if "subagents" in p.relative_to(transcripts).parts}
    files.sort(key=lambda p: p in subs)  # a reply copied to a subagent stays main's
    for path in files:
        for key, model, sizes in _replies(path, str(path.relative_to(transcripts))):
            held = replies.get(key)
            if held is None or sizes["output"] > held[0]["output"]:
                replies[key] = (sizes, model, held[2] if held else path)
    if not replies:
        raise BadTranscripts("no reply to count")
    totals = {name: 0 for name in FIELDS}
    by_model: dict[str, dict[str, int]] = {}
    agents = {p: {**_agent(p, p not in subs), "replies": 0, **dict.fromkeys(FIELDS, 0), "total": 0} for p in files}
    for sizes, model, path in replies.values():
        slot = by_model.setdefault(model, {name: 0 for name in FIELDS})
        agents[path]["replies"] += 1
        for name, value in sizes.items():
            totals[name] += value
            slot[name] += value
            agents[path][name] += value
            agents[path]["total"] += value
    totals["total"] = sum(totals[name] for name in FIELDS)
    return {
        **totals,
        "replies": len(replies),
        "files": len(files),
        "subagent_files": len(subs),
        "by_model": by_model,
        "by_agent": sorted(agents.values(), key=lambda a: (-a["total"], a["agent"])),
    }


def source(counted: dict) -> str:
    """The `source` text of a run record."""
    return (f"harness/tokens.py over every session transcript (main + {counted['subagent_files']} "
            f"subagent files), {counted['replies']} replies deduplicated by message id")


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
