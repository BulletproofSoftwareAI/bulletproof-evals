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
    phase in force at its time; a subagent keeps one phase for its whole life, the one the
    main session's dispatch of it names, or else the one in force when it was dispatched (or
    started, if no dispatch of it is found). A Write or Edit that failed sets no phase. Work before any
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
# An Edit of the state file that starts at the number: it is the phase's only if the object it
# is in ends right before "current_step", as current_phase does in the workflow's state file.
STATE_EDIT = re.compile(r"""\s{0,99}["']number["']\s{0,9}:\s{0,9}["']?""" + _N
                        + r"""[^{}]{0,300}\}\s{0,99},\s{0,99}["']current_step["']""")
STATE_FILE = "conductor-state.json"
# In a script: open(X, 'w'), X.write_text(, Path(X).write_text( or writeFileSync(X, where X is
# the quoted file name or a variable set to it. Every repeat is bounded or ends at a quote:
# the text is not trusted, and a slow pattern would hang the count.
_QUOTED = r"""[fr]?["'](?:[^"'\n]{0,300}/)?conductor-state\.json["']"""
STATE_NAMED = re.compile(r"\b(\w{1,60})\s{0,9}=(?!=)[^=;\n]{0,100}?" + _QUOTED + r"\s{0,9}\)?\s{0,9}(?:$|[\n;,)])")
SHELL_NAMED = re.compile(r"""\b(\w{1,60})=["']?(?:[^\s"';&=]{0,300}/)?conductor-state\.json\b""")
# A quoted string (kept), or a comment.
COMMENT = re.compile(r"""("[^"\n]*"|'[^'\n]*')|(?:^|(?<=\s))#[^\n]*""", re.M)
HEREDOC = re.compile(r"""<<-?\s{0,9}["']?(\w{1,60})""")
# A redirect, pipe or separator inside quotes is text. Each is held as another character
# while the command is cut up, and put back in what comes out.
QUOTED = re.compile(r""""(?:[^"\\\n]|\\.)*"|'[^'\n]*'""")
MASK = str.maketrans("<>|;&", "\ue001\ue002\ue003\ue004\ue005")
UNMASK = str.maketrans("\ue001\ue002\ue003\ue004\ue005", "<>|;&")
IN_PLACE = re.compile(r"-[A-Za-z]{0,9}i(?:\.\w{1,9})?|--in-place\S{0,20}")
MAX_LINE = 64 * 2**20  # bytes; a longer line or sidecar is not read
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


def _blocks(entry: dict, kind: str) -> list[dict]:
    message = entry.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return [b for b in (content if isinstance(content, list) else [])
            if isinstance(b, dict) and b.get("type") == kind]


def _pieces(command: str):
    """The simple commands of a shell command in order, each with the here-document it reads."""
    lines, n = command.split("\n"), 0
    while n < len(lines):
        line, body = lines[n], []
        n += 1
        ends = HEREDOC.search(line)
        if ends:
            while n < len(lines) and lines[n].strip() != ends[1]:
                body.append(lines[n])
                n += 1
            n += 1
        text = "\n" + "\n".join(body) if ends else ""
        for piece in re.split(r"[;&]", line):
            if "<<" in piece:
                yield piece, text
                text = ""  # one reader each, so that a line of many "<<" copies nothing
            else:
                yield piece, ""


def _written_text(command: str) -> str:
    """The part of a shell command that says what it writes to the state file; "" if it only
    reads the file, or writes what it read somewhere else. It reads the text and does not run
    it: a write behind a condition counts, and a path or number built at run time is missed."""
    shell = set(SHELL_NAMED.findall(command))
    last = ""  # what the last write of the state file wrote
    saved: dict[str, str] = {}  # file -> the last piece that wrote it
    plain = QUOTED.sub(lambda m: m[0].translate(MASK), command)
    for piece, body in _pieces(re.sub(r"\d?>\s{0,9}/dev/null", " ", plain)):
        words = [w.strip("\"'(){},") for w in piece.replace(">", " > ").replace("|", " | ").split()]
        names = [STATE_FILE if w[:1] == "$" and w.lstrip("${") in shell else w.rsplit("/", 1)[-1] for w in words]
        verbs = set(words)
        text = piece + body
        written = {name for before, name in zip(words, names[1:]) if before in (">", "tee", "sponge", "-a")}
        if verbs & {"sed", "perl", "yq"} and any(map(IN_PLACE.fullmatch, words)):
            written.add(names[-1])
        if STATE_FILE in written:
            last = text
        if verbs & {"mv", "cp"} and len(names) > 2:
            if names[-1] == STATE_FILE and names[-2] in saved:
                last = saved[names[-2]]
            saved.pop(names[-1], None)
        saved.update(dict.fromkeys(written, text))
    held = "|".join([_QUOTED, *(rf"\b{re.escape(n)}\b" for n in sorted(set(STATE_NAMED.findall(command)))[:20])])
    script = None
    for script in re.finditer(
            rf"""\bopen\(\s{{0,9}}(?:os\.path\.join\([^()\n]{{0,100}}?)?(?:{held})\s{{0,9}}\)?\s{{0,9}},"""
            rf"""\s{{0,9}}(?:mode\s{{0,9}}=\s{{0,9}})?["'](?:w|r\+)"""
            rf"""|(?:{held})\s{{0,9}}\)?\s{{0,9}}\.(?:write_text\(|open\(\s{{0,9}}["']w)"""
            rf"""|\bwriteFile(?:Sync)?\(\s{{0,9}}(?:{held})""", command):
        pass
    last = last.translate(UNMASK)
    if not script or last and command.find(last, script.end()) >= 0:  # the shell wrote it later
        return last
    # What the script did before it saved, and the statement that saves: the rest of its line
    # and the lines indented under it.
    start = command.rfind("\n", 0, script.start()) + 1
    first, *more = command[start:].split("\n")
    margin = len(first) - len(first.lstrip())
    end = script.end() - start
    kept = [command[:script.end()], *re.split(r";", first[end:], maxsplit=1)[:1]]
    for line in more:
        if line.strip() and len(line) - len(line.lstrip()) <= margin:
            break
        kept.append("\n" + line)
    return "".join(kept)


def _written_phase(content: str) -> list[str]:
    """The phase in a whole state file: its own current_phase, not one in a history list."""
    phase = _load(content)
    for key in ("current_phase", "number"):
        phase = phase.get(key) if isinstance(phase, dict) else None
    text = str(phase) if type(phase) in (int, float, str) else ""
    return [text] if re.fullmatch(_N, text) else []


def _events(entry: dict, seen: set[str]) -> list[tuple]:
    """What a main-session reply says about phases, as (kind, tool id, old, new): a "dispatch"
    of a subagent (new is None if it names no phase), a "state" write of the state file, or
    an "edit" that starts at the phase's number and does not name the key. A call whose id
    is in seen was read before: a transcript may repeat an entry later."""
    found = []
    for block in _blocks(entry, "tool_use"):
        name, given, tool = block.get("name"), block.get("input"), _text(block.get("id"))
        if not isinstance(given, dict) or tool in seen:
            continue
        if tool:
            seen.add(tool)
        if name in ("Agent", "Task"):
            named = NAMED_PHASE.search(_text(given.get("description")))
            found.append(("dispatch", tool, None, _phase(named[1]) if named else None))
            continue
        command = COMMENT.sub(lambda m: m[1] or "", _text(given.get("command")))
        written = _written_text(command) if name == "Bash" else ""
        if written or name in ("Write", "Edit") and Path(_text(given.get("file_path"))).name == STATE_FILE:
            hits = _written_phase(_text(given.get("content"))) if name == "Write" else [
                a or b for a, b in STATE_PHASE.findall(written or _text(given.get("new_string")))]
            if hits:
                # A shell command that failed may have written the file first: its id is not kept.
                found.append(("state", "" if name == "Bash" else tool, None, _phase(hits[-1])))
            elif name == "Edit":
                old, new = (STATE_EDIT.match(_text(given.get(k))) for k in ("old_string", "new_string"))
                if old and new:
                    found.append(("edit", tool, _phase(old[1]), _phase(new[1])))
    return found


def _timeline(events: list[tuple]) -> list[tuple[tuple, str]]:
    """When each phase came into force, from (time, event) pairs in any order. An edit counts
    only if it replaces the number the state file had by then (before any write of it was
    seen, the phase in force): a dispatch does not change the file."""
    out: list[tuple[tuple, str]] = []
    written = None
    for when, (kind, _tool, old, new) in sorted(events, key=lambda e: e[0]):  # stable
        if new is None or kind == "edit" and old != (written or (out[-1][1] if out else None)):
            continue
        if kind != "dispatch":
            written = new
        out.append((when, new))
    return out


def scrubbed(text: str) -> str:
    return re.sub(r"sk-ant-\S*", "[scrubbed]", text)


def _label(value, default):
    """Text from a transcript that goes into a committed record: short, and no login."""
    if not isinstance(value, str) or not value:
        return default
    return scrubbed(value)[:100]


def _agent(path: Path, is_main: bool) -> dict:
    """Who a transcript belongs to: the main session, or a subagent from its .meta.json."""
    if is_main:
        return {"agent": _label(path.stem, "unnamed"), "type": "main", "description": None, "dispatch": ""}
    meta: object = {}
    side = path.with_name(path.stem + ".meta.json")
    if side.is_file() and not side.is_symlink():
        try:
            with open(side, "rb") as handle:
                meta = _load(handle.read(MAX_LINE).decode(errors="replace"))
        except OSError:  # unreadable: the agent keeps its file name
            pass
    meta = meta if isinstance(meta, dict) else {}
    kind, desc = meta.get("agentType"), meta.get("description")
    kind = _label(kind, "unknown")
    desc = desc if isinstance(desc, str) else None
    return {"agent": _label(path.stem, "unnamed"), "type": "subagent named main" if kind == "main" else kind,
            "description": _label(desc, None), "dispatch": _text(meta.get("toolUseId"))}


def _session(path: Path, root: Path) -> Path:
    """The main session a transcript belongs to: its own path without the suffix, or the
    directory a subagent ran under (<session>/subagents/...)."""
    inside = path.relative_to(root)
    parts = inside.parts
    return Path(*parts[:parts.index("subagents")]) if "subagents" in parts else inside.with_suffix("")


def _phase_at(timeline: list[tuple[tuple, str]], when: tuple | None) -> str:
    if when and len(when) == 2:
        when = (*when, float("inf"))
    at = bisect.bisect_right(timeline, when, key=lambda m: m[0]) if when else 0
    return timeline[at - 1][1] if at else UNMARKED


def _lines(path: Path):
    """A file's lines as bytes, one at a time, split at newlines only: a JSON string may hold
    U+2028 and its like as they are."""
    with open(path, "rb") as handle:
        while line := handle.readline(MAX_LINE + 1):
            if len(line) > MAX_LINE:
                raise RuntimeError(f"{path.name} has a line over {MAX_LINE} bytes: not counted")
            yield line


def _stop(error: OSError):
    raise error


def count(transcripts: Path) -> dict:
    # key -> (counts, model, file, when); when is (timestamp, line number over all files), so
    # that entries with one timestamp keep their order
    replies: dict[str, tuple[dict, str, Path, tuple | None]] = {}
    lines = 0
    # Never follow a link the builder may have planted, the directory itself included.
    if transcripts.is_symlink():
        raise RuntimeError(f"{transcripts} is a link, not a run's transcripts")
    if not transcripts.is_dir():
        raise RuntimeError(f"{transcripts} is not a directory")
    files = sorted(Path(d) / f for d, _dirs, names in os.walk(transcripts, onerror=_stop, followlinks=False)
                   for f in names if f.endswith(".jsonl")
                   and not os.path.islink(os.path.join(d, f)) and os.path.isfile(os.path.join(d, f)))
    subagents = {path for path in files if "subagents" in path.relative_to(transcripts).parts}
    files.sort(key=lambda p: p in subagents)  # a reply copied into a subagent's file stays main's
    bad = 0
    events: dict[Path, list[tuple]] = {}  # per main session
    read: dict[Path, set[str]] = {}  # ids of the calls already read, per main session
    failed: set[tuple] = set()  # (session, tool id) of calls that came back as an error
    known: set[str] = set()  # ids of main-session entries: a subagent's file may start with copies
    started: dict[Path, tuple] = {}
    for path in files:
        said = events.setdefault(_session(path, transcripts), [])
        # A file that cannot be read stops the count: a total without it would look exact.
        for raw in _lines(path):
            lines += 1
            line = raw.decode(errors="replace")
            if not line.strip():
                continue
            entry = _load(line)
            if not isinstance(entry, dict):
                bad += 1
                continue
            instant = _instant(entry.get("timestamp"))
            when = (instant, lines) if instant else None
            message = entry.get("message") if isinstance(entry.get("message"), dict) else {}
            ids = {_text(entry.get("uuid")), _text(message.get("id"))} - {""}
            if path not in subagents:
                known |= ids
                failed |= {(_session(path, transcripts), _text(b.get("tool_use_id")))
                           for b in _blocks(entry, "tool_result")
                           if b.get("is_error") is True and _text(b.get("tool_use_id"))}
            elif when and not ids & known:
                started[path] = min(when, started.get(path, when))
            if entry.get("type") != "assistant":
                continue
            if not message:
                continue
            if when and path not in subagents:
                # The calls of one entry keep their order too; its own reply comes after them.
                said += [((*when, n), event) for n, event in enumerate(_events(entry, read.setdefault(_session(path, transcripts), set())))]
            usage = message.get("usage")
            if not isinstance(usage, dict):
                continue
            key = next((k for k in (message.get("id"), entry.get("requestId"), entry.get("uuid"))
                        if isinstance(k, str) and k), None)
            if key is None:
                continue
            model = _label(message.get("model"), "unknown")
            values = {name: _amount(usage.get(field)) for name, field in FIELDS.items()}
            held = replies.get(key)
            if held is None or values["output"] > held[0]["output"]:
                replies[key] = (values, model, path, when)
    # A Write or Edit that failed changed nothing. A subagent may do its work and then fail.
    events = {session: [e for e in said if e[1][0] == "dispatch" or (session, e[1][1]) not in failed]
              for session, said in events.items()}
    timelines = {session: _timeline(said) for session, said in events.items()}
    dispatches = {(session, event[1]): (when, event[3]) for session, said in events.items()
                  for when, event in said if event[0] == "dispatch" and event[1]}
    totals = {name: 0 for name in FIELDS}
    by_model: dict[str, dict[str, int]] = {}
    agents: dict[Path, dict] = {}
    phases: dict[str, dict] = {}
    for values, model, path, when in replies.values():
        timeline = timelines[_session(path, transcripts)]
        if path not in agents:
            who = _agent(path, path not in subagents)
            if path not in subagents:
                who.update(phase=None, phase_source="time")
            else:
                # Its own file names the call that started it; that call says the phase.
                when, named = dispatches.get((_session(path, transcripts), who["dispatch"]),
                                             (started.get(path), None))
                who.update(phase=named or _phase_at(timeline, when),
                           phase_source="description" if named else "time")
            del who["dispatch"]
            agents[path] = {**who, "models": set(), "replies": 0, "max_context": 0,
                            **{name: 0 for name in FIELDS}, "total": 0}
        agent = agents[path]
        agent["models"].add(model)
        number = _phase_at(timeline, when) if agent["type"] == "main" else agent["phase"]
        phase = phases.setdefault(number, {"phase": number, "replies": 0,
                                           **{name: 0 for name in FIELDS}, "total": 0})
        slot = by_model.setdefault(model, {name: 0 for name in FIELDS})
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
        agent["models"] = sorted(agent["models"])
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
        and row["phase_source"] in (("time",) if row["type"] == "main" else ("description", "time"))
        and isinstance(row["models"], list) and all(isinstance(m, str) and m for m in row["models"])))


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
        if part == "by_phase" and len({row["phase"] for row in rows}) != len(rows):
            problems.append("tokens.by_phase has a phase twice")
        if any(sum(row[name] for name in FIELDS) != row["total"] for row in rows):
            problems.append(f"tokens.{part} has a row whose fields do not add up to its total")
        for name in (*FIELDS, "total"):
            got = sum(row[name] for row in rows)
            if type(toks.get(name)) is not int or got != toks[name]:
                problems.append(f"tokens.{part} {name} adds up to {got}, not {toks.get(name)}")
    if "replies" in toks and (type(toks["replies"]) is not int or toks["replies"] < 0):
        problems.append("tokens.replies is not a count")
    if not problems:
        replies = {part: sum(row["replies"] for row in toks[part]) for part in ("by_agent", "by_phase")}
        if len({*replies.values(), toks.get("replies", replies["by_agent"])}) != 1:
            problems.append(f"the reply counts differ: {replies}")
    return problems


def with_breakdown(toks: dict, transcripts: Path) -> dict:
    """toks with by_agent and by_phase. If the transcripts are there they are counted again
    and must give the same totals; without them a saved breakdown must add up."""
    if not transcripts.is_symlink() and not transcripts.exists():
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
