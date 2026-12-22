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
    dispatch description (N may be decimal, 2.5 say). A main-session reply takes the
    phase in force at its time; a subagent keeps one phase for its whole life, the one
    its own description names or else the one in force when it started. Work before any
    marker, and every reply of a build with no markers, is "unmarked". The markers are
    read from text, so a phase change written some other way is noticed only at the next
    marker: the total is exact, the split by phase is as good as the markers.

The agent under test writes the transcripts, so nothing in them is trusted: a line that
does not parse is counted in unparsed_lines, and a token count that is not a non-negative
integer, or is over MAX_COUNT, counts as 0.

The stream-json `result` event's modelUsage is reported beside it as a cross-check;
it is not the source.

Usage: python3 harness/tokens.py TRANSCRIPTS_DIR [--stream STREAM_JSONL]
Prints one JSON object.
"""
from __future__ import annotations

import argparse
import bisect
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

FIELDS = {
    "input": "input_tokens",
    "output": "output_tokens",
    "cache_read": "cache_read_input_tokens",
    "cache_creation": "cache_creation_input_tokens",
}


UNMARKED = "unmarked"
_N = r"([0-9]{1,3}(?:\.[0-9]{1,2})?)(?!\.?[0-9])"
MAX_COUNT = 10**12  # no reply has this many tokens: a larger number is not a count
# {"current_phase": {..."number": N, or current_phase.number = N, ['current_phase']['number'] = N
STATE_PHASE = re.compile(
    r"""current_phase\W{0,8}[:=]\s*\{[^{}]{0,300}?\bnumber\W{1,6}(?<!-)""" + _N
    + r"""|current_phase\W{1,8}number\W{0,4}(?<![=!<>])=(?!=)\s*\W?(?<!-)""" + _N)
# An Edit of the state file that starts at the number itself, naming no key it belongs to.
STATE_EDIT = re.compile(r"""\s*["']number["']\s*:\s*["']?""" + _N)
STATE_FILE = "conductor-state.json"
STATE_IN_COMMAND = re.compile(r"(?<![\w.-])conductor-state\.json(?![\w.-])")
NAMED_PHASE = re.compile(r"\bphase\s*" + _N, re.I)


def _load(text: str):
    """The JSON value, or None if it does not parse (too deep or a too-long number included)."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _instant(value) -> datetime | None:
    """A timestamp with an offset, as a UTC instant; None if it is not one."""
    try:
        when = datetime.fromisoformat(value) if isinstance(value, str) else None
        return when.astimezone(timezone.utc) if when and when.tzinfo else None
    except (ValueError, OverflowError):
        return None


def _amount(value) -> int:
    return value if type(value) is int and 0 <= value <= MAX_COUNT else 0


def _text(value) -> str:
    """Text from a transcript; anything else is no text (str() of a deep list can crash)."""
    return value if isinstance(value, str) else ""


def _phase(number: str) -> str:
    """One name per phase: 3, 03 and 3.0 are the same."""
    return f"{float(number):g}"


def _events(entry: dict) -> list[tuple]:
    """What a main-session reply says about phases: ("dispatch", N) for a subagent dispatch
    that names its phase, ("state", N) for a write to the state file, ("edit", old, new) for
    an Edit of a bare `"number": N`, which could belong to another key (current_step)."""
    found = []
    content = (entry.get("message") or {}).get("content")
    for block in content if isinstance(content, list) else []:
        if not isinstance(block, dict) or block.get("type") != "tool_use":
            continue
        name, given = block.get("name"), block.get("input")
        if not isinstance(given, dict):
            continue
        if name in ("Agent", "Task"):
            found += [("dispatch", _phase(n)) for n in NAMED_PHASE.findall(_text(given.get("description")))[:1]]
        elif name == "Bash" and STATE_IN_COMMAND.search(_text(given.get("command"))) \
                or name in ("Write", "Edit") and Path(_text(given.get("file_path"))).name == STATE_FILE:
            text = "\n".join(_text(given.get(k)) for k in ("command", "content", "new_string"))
            hits = [a or b for a, b in STATE_PHASE.findall(text)]
            if hits:
                found.append(("state", _phase(hits[-1])))
            elif name == "Edit":
                old, new = (STATE_EDIT.match(_text(given.get(k))) for k in ("old_string", "new_string"))
                if old and new:
                    found.append(("edit", _phase(old[1]), _phase(new[1])))
    return found


def _timeline(events: list[tuple]) -> list[tuple[datetime, str]]:
    """When each phase came into force, from (time, event) pairs in any order. An edit counts
    only if it replaces the phase in force at its time."""
    out: list[tuple[datetime, str]] = []
    for when, event in sorted(events, key=lambda e: e[0]):  # stable: one reply keeps its order
        if event[0] != "edit" or (out and out[-1][1] == event[1]):
            out.append((when, event[-1]))
    return out


def _label(value, default):
    """Text from a transcript that goes into a committed record: short, and no login."""
    if not isinstance(value, str) or not value:
        return default
    return re.sub(r"sk-ant-\S*", "[scrubbed]", value)[:100]


def _agent(path: Path, is_main: bool) -> dict:
    """Who a transcript belongs to: the main session, or a subagent from its .meta.json."""
    if is_main:
        return {"agent": _label(path.stem, "unnamed"), "type": "main", "description": None, "named": []}
    meta = {}
    side = path.with_name(path.stem + ".meta.json")
    if side.is_file() and not side.is_symlink():
        try:
            meta = _load(side.read_text(errors="replace"))
        except OSError:  # unreadable: the agent keeps its file name
            pass
    meta = meta if isinstance(meta, dict) else {}
    kind, desc = meta.get("agentType"), meta.get("description")
    kind = _label(kind, "unknown")
    desc = desc if isinstance(desc, str) else None
    return {"agent": _label(path.stem, "unnamed"), "type": "subagent named main" if kind == "main" else kind,
            "description": _label(desc, None),
            "named": [_phase(n) for n in NAMED_PHASE.findall(desc or "")[:1]]}


def _session(path: Path, root: Path) -> str:
    """The main session a transcript belongs to: its own, or the one a subagent ran under
    (<session>/subagents/...)."""
    parts = path.relative_to(root).parts
    at = parts.index("subagents") if "subagents" in parts else None
    return path.stem if at is None else parts[at - 1] if at else ""


def _phase_at(timeline: list[tuple[datetime, str]], when: datetime | None) -> str:
    at = bisect.bisect_right(timeline, when, key=lambda m: m[0]) if when else 0
    return timeline[at - 1][1] if at else UNMARKED


def _lines(path: Path):
    """A file's lines as bytes, one at a time, split at newlines only: a JSON string may hold
    U+2028 and its like as they are."""
    with open(path, "rb") as handle:
        yield from handle


def _stop(error: OSError):
    raise error


def count(transcripts: Path) -> dict:
    # key -> (usage, model, file, timestamp)
    replies: dict[str, tuple[dict, str, Path, datetime | None]] = {}
    # Never follow a link the builder may have planted in its transcripts directory.
    files = sorted(Path(d) / f for d, _dirs, names in os.walk(transcripts, onerror=_stop, followlinks=False)
                   for f in names if f.endswith(".jsonl")
                   and not os.path.islink(os.path.join(d, f)) and os.path.isfile(os.path.join(d, f)))
    subagents = {path for path in files if "subagents" in path.relative_to(transcripts).parts}
    files.sort(key=lambda p: p in subagents)  # a reply copied into a subagent's file stays main's
    bad = 0
    events: dict[str, list[tuple]] = {}  # per main session
    started: dict[Path, datetime] = {}
    for path in files:
        said = events.setdefault(_session(path, transcripts), [])
        # A file that cannot be read stops the count: a total without it would look exact.
        for raw in _lines(path):
            line = raw.decode(errors="replace")
            if not line.strip():
                continue
            entry = _load(line)
            if not isinstance(entry, dict):
                bad += 1
                continue
            when = _instant(entry.get("timestamp"))
            if entry.get("type") != "assistant":
                continue
            message = entry.get("message")
            if not isinstance(message, dict):
                continue
            if when and path not in subagents:
                said += [(when, event) for event in _events(entry)]
            usage = message.get("usage")
            if not isinstance(usage, dict):
                continue
            key = next((k for k in (message.get("id"), entry.get("requestId"), entry.get("uuid"))
                        if isinstance(k, str) and k), None)
            if key is None:
                continue
            model = _label(message.get("model"), "unknown")
            held = replies.get(key)
            if held is None or _amount(usage.get("output_tokens")) > _amount(held[0].get("output_tokens")):
                replies[key] = (usage, model, path, when)
    timelines = {session: _timeline(said) for session, said in events.items()}
    dispatched = {(session, event[1]) for session, said in events.items()
                  for _when, event in said if event[0] == "dispatch"}
    for _usage, _model, path, when in replies.values():
        if when:
            started[path] = min(when, started.get(path, when))
    totals = {name: 0 for name in FIELDS}
    by_model: dict[str, dict[str, int]] = {}
    agents: dict[Path, dict] = {}
    phases: dict[str, dict] = {}
    for usage, model, path, when in replies.values():
        timeline = timelines[_session(path, transcripts)]
        if path not in agents:
            who = _agent(path, path not in subagents)
            if path not in subagents:
                who.update(phase=None, phase_source="time")
            else:
                # A phase its own file names counts only if the main session dispatched one.
                named = [n for n in who["named"] if (_session(path, transcripts), n) in dispatched]
                who.update(phase=named[0] if named else _phase_at(timeline, started.get(path)),
                           phase_source="description" if named else "time")
            del who["named"]
            agents[path] = {**who, "models": [], "replies": 0, "max_context": 0,
                            **{name: 0 for name in FIELDS}, "total": 0}
        agent = agents[path]
        if model not in agent["models"]:
            agent["models"].append(model)
        number = _phase_at(timeline, when) if agent["type"] == "main" else agent["phase"]
        phase = phases.setdefault(number, {"phase": number, "replies": 0,
                                           **{name: 0 for name in FIELDS}, "total": 0})
        slot = by_model.setdefault(model, {name: 0 for name in FIELDS})
        values = {name: _amount(usage.get(field)) for name, field in FIELDS.items()}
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
        "subagent_files": len(subagents),
        "unparsed_lines": bad,
        "by_model": by_model,
        "by_agent": sorted(agents.values(), key=lambda a: (-a["total"], a["agent"])),
        "by_phase": sorted(phases.values(),
                           key=lambda p: (p["phase"] != UNMARKED, float(p["phase"])
                                          if p["phase"] != UNMARKED else 0)),
    }


def _row_text_ok(row: dict, part: str) -> bool:
    phase = row["phase"]
    if part == "by_agent" and row["type"] == "main":
        phase_ok = phase is None  # the main session runs through every phase
    else:
        phase_ok = isinstance(phase, str) and (phase == UNMARKED or bool(re.fullmatch(_N, phase)))
    return phase_ok and (part == "by_phase" or (
        all(isinstance(row[k], str) and row[k] for k in ("agent", "type"))
        and isinstance(row["description"], (str, type(None)))
        and row["phase_source"] in ("description", "time")
        and isinstance(row["models"], list) and all(isinstance(m, str) for m in row["models"])))


def breakdown_problems(toks: dict) -> list[str]:
    """Why a token block's per-agent and per-phase parts do not account for its total."""
    problems = []
    for part in ("by_agent", "by_phase"):
        rows = toks.get(part)
        if not isinstance(rows, list):
            problems.append(f"tokens.{part} is missing")
            continue
        extra = ("agent", "type", "description", "phase_source", "models") if part == "by_agent" else ()
        counts = ("replies", *FIELDS, "total", *(("max_context",) if part == "by_agent" else ()))
        if not all(isinstance(row, dict) and set(row) == {*counts, *extra, "phase"}
                   and all(type(row[k]) is int and row[k] >= 0 for k in counts)
                   and _row_text_ok(row, part) for row in rows):
            problems.append(f"tokens.{part} has a row this counter does not write")
            continue
        if any(sum(row[name] for name in FIELDS) != row["total"] for row in rows):
            problems.append(f"tokens.{part} has a row whose fields do not add up to its total")
        for name in (*FIELDS, "total"):
            got = sum(row[name] for row in rows)
            if got != toks.get(name):
                problems.append(f"tokens.{part} {name} adds up to {got}, not {toks.get(name)}")
    if not problems:
        replies = {part: sum(row["replies"] for row in toks[part]) for part in ("by_agent", "by_phase")}
        if len({*replies.values(), toks.get("replies", replies["by_agent"])}) != 1:
            problems.append(f"the reply counts differ: {replies}")
    return problems


def with_breakdown(toks: dict, transcripts: Path) -> dict:
    """toks with by_agent and by_phase. If the transcripts are there they are counted again
    and must give the same totals; without them a saved breakdown must add up."""
    if not transcripts.is_dir():
        if not breakdown_problems(toks):
            return toks
        raise RuntimeError(f"no token breakdown saved and no transcripts at {transcripts}")
    again = count(transcripts)
    names = (*FIELDS, "total", *(["replies"] if "replies" in toks else []))
    differ = [name for name in names if again[name] != toks.get(name)]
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
