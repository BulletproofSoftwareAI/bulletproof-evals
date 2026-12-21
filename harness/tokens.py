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
  * by_agent and by_phase split the same replies, so each adds up to the total. A reply
    belongs to the transcript its counted entry was read from (the main session or one
    subagent). Phases come from markers in the main session, in time order: a
    `current_phase` number written to the workflow state, or "Phase N" in a subagent's
    dispatch description. A main-session reply takes the phase in force at its time; a
    subagent keeps one phase for its whole life, the one its own description names or
    else the one in force when it started. Work before any marker, and every reply of a
    build with no phases (the plain arm), is "unmarked".

The stream-json `result` event's modelUsage is reported beside it as a cross-check;
it is not the source.

Usage: python3 harness/tokens.py TRANSCRIPTS_DIR [--stream STREAM_JSONL]
Prints one JSON object.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

FIELDS = {
    "input": "input_tokens",
    "output": "output_tokens",
    "cache_read": "cache_read_input_tokens",
    "cache_creation": "cache_creation_input_tokens",
}


UNMARKED = "unmarked"
STATE_PHASE = re.compile(r"""current_phase\\?["']?\]?\s*[:=]\s*\{\s*\\?["']number\\?["']\s*:\s*(\d+)""")
NAMED_PHASE = re.compile(r"\bphase\s*(\d+)\b", re.I)


def _markers(entry: dict) -> list[str]:
    """Phase numbers a main-session reply sets: state writes and subagent dispatches."""
    found = []
    content = (entry.get("message") or {}).get("content")
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        given = block.get("input")
        if not isinstance(given, dict):
            continue
        if block.get("name") in ("Agent", "Task"):
            found += NAMED_PHASE.findall(str(given.get("description") or ""))[:1]
        elif block.get("name") in ("Bash", "Write", "Edit"):
            text = " ".join(str(given.get(k) or "") for k in ("command", "content", "new_string"))
            found += STATE_PHASE.findall(text)[-1:]
    return found


def _agent(path: Path) -> dict:
    """Who a transcript belongs to: the main session, or a subagent from its .meta.json."""
    if "subagents" not in path.parts:
        return {"agent": path.stem, "type": "main", "description": None}
    meta = {}
    side = path.with_name(path.stem + ".meta.json")
    if side.is_file() and not side.is_symlink():
        try:
            meta = json.loads(side.read_text(errors="replace"))
        except json.JSONDecodeError:
            pass
    meta = meta if isinstance(meta, dict) else {}
    desc = meta.get("description")
    return {"agent": path.stem, "type": str(meta.get("agentType") or "unknown")[:100],
            "description": None if desc is None else str(desc)[:100]}


def _phase_at(timeline: list[tuple[str, str]], when: str | None) -> str:
    phase = UNMARKED
    for at, number in timeline:
        if when is None or at > when:
            break
        phase = number
    return phase


def count(transcripts: Path) -> dict:
    # key -> (usage, model, file, timestamp)
    replies: dict[str, tuple[dict, str, Path, str | None]] = {}
    # Never follow a link the builder may have planted in its transcripts directory.
    files = sorted(Path(d) / f for d, _dirs, names in os.walk(transcripts, followlinks=False)
                   for f in names if f.endswith(".jsonl")
                   and not os.path.islink(os.path.join(d, f)) and os.path.isfile(os.path.join(d, f)))
    bad = 0
    timeline: list[tuple[str, str]] = []
    started: dict[Path, str] = {}
    for path in files:
        for line in path.read_text(errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if not isinstance(entry, dict):
                bad += 1
                continue
            when = entry.get("timestamp")
            when = when if isinstance(when, str) else None
            if when and path not in started:
                started[path] = when
            if entry.get("type") != "assistant":
                continue
            message = entry.get("message") or {}
            if when and "subagents" not in path.parts:
                timeline += [(when, number) for number in _markers(entry)]
            usage = message.get("usage")
            if not isinstance(usage, dict):
                continue
            key = message.get("id") or entry.get("requestId") or entry.get("uuid")
            if not key:
                continue
            model = message.get("model") or "unknown"
            held = replies.get(key)
            if held is None or (usage.get("output_tokens") or 0) > (held[0].get("output_tokens") or 0):
                replies[key] = (usage, model, path, when)
    timeline.sort(key=lambda m: m[0])  # stable: markers of one reply keep their order
    totals = {name: 0 for name in FIELDS}
    by_model: dict[str, dict[str, int]] = {}
    agents: dict[Path, dict] = {}
    phases: dict[str, dict] = {}
    for usage, model, path, when in replies.values():
        if path not in agents:
            who = _agent(path)
            if who["type"] == "main":
                who.update(phase=None, phase_source="time")
            else:
                named = NAMED_PHASE.findall(who["description"] or "")[:1]
                who.update(phase=named[0] if named else _phase_at(timeline, started.get(path)),
                           phase_source="description" if named else "time")
            agents[path] = {**who, "models": [], "replies": 0, "max_context": 0,
                            **{name: 0 for name in FIELDS}, "total": 0}
        agent = agents[path]
        if model not in agent["models"]:
            agent["models"].append(model)
        number = _phase_at(timeline, when) if agent["type"] == "main" else agent["phase"]
        phase = phases.setdefault(number, {"phase": number, "replies": 0,
                                           **{name: 0 for name in FIELDS}, "total": 0})
        slot = by_model.setdefault(model, {name: 0 for name in FIELDS})
        values = {name: int(usage.get(field) or 0) for name, field in FIELDS.items()}
        for name, value in values.items():
            totals[name] += value
            slot[name] += value
        for part in (agent, phase):
            part["replies"] += 1
            for name, value in values.items():
                part[name] += value
            part["total"] += sum(values.values())
        agent["max_context"] = max(agent["max_context"], sum(values.values()) - values["output"])
    totals["total"] = sum(totals[name] for name in FIELDS)
    for agent in agents.values():
        agent["models"].sort()
    return {
        **totals,
        "replies": len(replies),
        "files": len(files),
        "subagent_files": sum("subagents" in p.parts for p in files),
        "unparsed_lines": bad,
        "by_model": by_model,
        "by_agent": sorted(agents.values(), key=lambda a: (-a["total"], a["agent"])),
        "by_phase": sorted(phases.values(),
                           key=lambda p: (p["phase"] != UNMARKED, int(p["phase"])
                                          if p["phase"] != UNMARKED else 0)),
    }


def breakdown_problems(toks: dict) -> list[str]:
    """Why a token block's per-agent and per-phase parts do not account for its total."""
    problems = []
    for part in ("by_agent", "by_phase"):
        rows = toks.get(part)
        if not isinstance(rows, list):
            problems.append(f"tokens.{part} is missing")
            continue
        for name in (*FIELDS, "total"):
            got = sum(row[name] for row in rows)
            if got != toks[name]:
                problems.append(f"tokens.{part} {name} adds up to {got}, not {toks[name]}")
    return problems


def with_breakdown(toks: dict, transcripts: Path) -> dict:
    """toks with by_agent and by_phase. A count saved before they existed is counted again
    from the transcripts and must give the same totals."""
    if not breakdown_problems(toks):
        return toks
    if not transcripts.is_dir():
        raise RuntimeError(f"no token breakdown saved and no transcripts at {transcripts}")
    again = count(transcripts)
    differ = [name for name in (*FIELDS, "total", "replies") if again[name] != toks.get(name)]
    if differ:
        raise RuntimeError("the transcripts give other totals than the saved count: " + ", ".join(
            f"{name} {again[name]} != {toks.get(name)}" for name in differ))
    problems = breakdown_problems(again)
    if problems:
        raise RuntimeError("; ".join(problems))
    return again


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
