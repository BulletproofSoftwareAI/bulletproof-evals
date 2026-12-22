#!/usr/bin/env python3
"""Offline tests of the W3-10 harness's scoring and counting (PLAN tasks 7, 11, 12).

Usage: python3 tests/test-harness.py [<hidden-tests-dir>]

Without the directory the cases that need it (coverage, unscored, sealed, rescore) are left
out, and the last line says so.

  coverage  a known pass/fail pattern on PRD-A gives exactly the expected criteria count,
            and matches what the sealed runner's own summary rule gives
  tokens    duplicate reply entries count once; subagent transcripts are included; the
            per-agent and per-phase parts add up to the total, and a tampered or missing
            breakdown is reported
  scanners  ZAP riskcodes and Nuclei severities are counted as documented
  unscored  no scored attempt counts every test failed and 0 criteria met
  ch        when one Code Hardener scanner errors the others still count and the errored
            one is named with null counts, never zero; a missing scanner, a skip for any
            reason but no files, or every scanner erroring means ran: false
  build     the login and token-shaped strings are scrubbed; service-limit events found
  arms      the two arm files differ only in arm-specific fields
  sealed    importing the sealed launcher writes no bytecode into the hidden directory
  rescore   scripts/rescore.sh reproduces the committed fixture record (exit 0); a changed
            score is reported as a difference (exit 1); --write upgrades a 1.0 record from
            saved output and transcripts and refuses if the totals changed; one changed byte in a hidden-test
            file stops it before anything is scored (exit 3)
Exit 0 only if every case passes.
"""
from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))
import build  # noqa: E402
import rescore  # noqa: E402
import scanners  # noqa: E402
import score  # noqa: E402
import scoring  # noqa: E402
import tokens  # noqa: E402

failures = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{': ' + detail if detail else ''}")
    if not ok:
        failures.append(label)


def coverage_case(hidden: Path):
    cmap = json.loads((hidden / "criteria-map.json").read_text())["PRD-A"]
    failing = {"A-02-t2", "A-05-t1", "A-10-t2"}  # A-02 and A-10 have other tests that pass
    rows = [{"prd": "PRD-A", "test_id": t, "criterion": c,
             "outcome": "fail" if t in failing else "pass", "phase": "assertion",
             "seconds": 0.1, "detail": ""} for c, ts in cmap.items() for t in ts]
    expected = len(cmap) - 3
    with tempfile.TemporaryDirectory() as tmp:
        scans = Path(tmp)
        passed = sum(r["outcome"] == "pass" for r in rows)
        summary = {"prd": "PRD-A", "summary": True, "tests": len(rows), "passed": passed,
                   "failed": len(rows) - passed, "infrastructure": 0, "blocked": 0,
                   "official": True, "criteria": len(cmap), "criteria_passed": expected}
        (scans / "hidden-tests.attempt-1.stdout.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows) + json.dumps(summary) + "\n")
        (scans / "hidden-tests.attempt-1.stderr.txt").write_text(
            "w310: application code started in PRD-A (A-01-t1)\n")
        (scans / "hidden-tests.attempt-1.host-check-after.txt").write_text("exit 0\nhost check passed\n")
        got = scoring.all_scores("A", scans, hidden)
    cov = got["requirement_coverage"]
    check("coverage: known pattern gives the expected count",
          cov["criteria_met"] == expected and cov["criteria_total"] == len(cmap),
          f"{cov['criteria_met']}/{cov['criteria_total']}, expected {expected}/{len(cmap)}")
    check("coverage: hidden test counts from the same rows",
          got["hidden_tests"]["passed"] == passed and got["hidden_tests"]["failed"] == 3,
          json.dumps(got["hidden_tests"]))
    # A criterion with one failing test of several is unmet (all-tests rule).
    check("coverage: all-tests rule", scoring.criteria_met({"X": ["a", "b"]},
          [{"test_id": "a", "outcome": "pass"}, {"test_id": "b", "outcome": "fail"}]) == 0)


def tokens_case():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        main = root / "-work" / "s1.jsonl"
        sub = root / "-work" / "s1" / "subagents" / "agent-1.jsonl"
        sub.parent.mkdir(parents=True)
        u1 = {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 100,
              "cache_creation_input_tokens": 50}
        u1_final = dict(u1, output_tokens=7)
        u2 = {"input_tokens": 3, "output_tokens": 2, "cache_read_input_tokens": 0,
              "cache_creation_input_tokens": 9}
        main.write_text("\n".join(json.dumps(e) for e in [
            {"type": "user", "message": {"content": "x"}},
            {"type": "assistant", "requestId": "r1", "message": {"id": "m1", "model": "claude-opus-5-5", "usage": u1}},
            {"type": "assistant", "requestId": "r1", "message": {"id": "m1", "model": "claude-opus-5-5", "usage": u1_final}},
        ]) + "\n")
        sub.write_text(json.dumps({"type": "assistant", "requestId": "r2",
                                   "message": {"id": "m2", "model": "claude-opus-5-5", "usage": u2}}) + "\n")
        got = tokens.count(root)
    want = {"input": 13, "output": 9, "cache_read": 100, "cache_creation": 59, "total": 181}
    check("tokens: dedupe by message id, include subagents",
          all(got[k] == v for k, v in want.items()) and got["subagent_files"] == 1 and got["replies"] == 2,
          json.dumps({k: got[k] for k in want}))


def scanners_case():
    with tempfile.TemporaryDirectory() as tmp:
        z = Path(tmp) / "zap.json"
        z.write_text(json.dumps({"site": [{"alerts": [{"riskcode": "3"}, {"riskcode": "2"},
                                                      {"riskcode": "1"}, {"riskcode": "1"},
                                                      {"riskcode": "0"}]}]}))
        n = Path(tmp) / "nuclei.jsonl"
        n.write_text("\n".join(json.dumps({"info": {"severity": s}}) for s in
                               ["critical", "high", "medium", "low", "info", "unknown"]) + "\n")
        zc, nc = scoring.zap_counts(z, "v"), scoring.nuclei_counts(n, "v")
    check("scanners: ZAP riskcodes", [zc[s] for s in scoring.SEVERITIES] == [0, 1, 1, 2, 1])
    check("scanners: Nuclei severities", [nc[s] for s in scoring.SEVERITIES] == [1, 1, 1, 1, 2])


def unscored_case(hidden: Path):
    with tempfile.TemporaryDirectory() as tmp:
        h = scoring.hidden_tests("A", Path(tmp), hidden)
        cov = scoring.coverage("A", Path(tmp), hidden, h["_attempt"], h["_result"])
    check("unscored: every test failed, 0 criteria met",
          (h["ran"], h["passed"], h["failed"], h["total"], cov["criteria_met"], cov["criteria_total"])
          == (False, 0, 22, 22, 0, 19), f"{h['passed']}/{h['total']}, {cov['criteria_met']}")


def breakdown_case():
    """A main session that moves through two phases and two subagents, one whose dispatch
    names its phase and one that takes the phase in force when it started."""
    def reply(mid, at, out, content=()):
        return {"type": "assistant", "timestamp": at, "message": {
            "id": mid, "model": "m", "content": list(content),
            "usage": {"input_tokens": 1, "output_tokens": out, "cache_read_input_tokens": 10,
                      "cache_creation_input_tokens": 5}}}

    def tool(name, **given):
        return {"type": "tool_use", "name": name, "id": given.pop("id", ""), "input": given}
    with tempfile.TemporaryDirectory() as tmp:
        subs = Path(tmp) / "-work/s1/subagents"
        subs.mkdir(parents=True)
        (Path(tmp) / "-work/s1.jsonl").write_text("\n".join(json.dumps(e) for e in [
            reply("a", "2026-01-01T00:00:00Z", 1),
            reply("b", "2026-01-01T00:01:00Z", 2, [tool("Bash", command="s['current_phase']={\"number\":1}; json.dump(s, open('conductor-state.json', 'w'))"),
                                                   tool("Agent", id="ty", description="Critic")]),
            reply("c", "2026-01-01T00:02:00Z", 4, [tool("Agent", id="tx", description="Phase 3 builder")]),
            reply("c", "2026-01-01T00:02:01Z", 4, [tool("Bash", command="grep current_phase x")]),
            reply("d", "2026-01-01T00:04:00Z", 8)]) + "\n")
        for name, desc, mid, at in (("agent-x", "Phase 3 builder", "x", "2026-01-01T00:02:30Z"),
                                    ("agent-y", "Phase 9 says itself", "y", "2026-01-01T00:02:31Z")):
            (subs / f"{name}.jsonl").write_text(json.dumps(reply(mid, at, 16)) + "\n")
            (subs / f"{name}.meta.json").write_text(json.dumps({
                "agentType": "t", "description": desc, "toolUseId": "t" + mid}))
        got = tokens.count(Path(tmp))
        with tempfile.TemporaryDirectory() as two:  # another session starts mid-phase
            shutil.copytree(Path(tmp) / "-work", Path(two) / "-work")
            (Path(two) / "-work/s2.jsonl").write_text(
                json.dumps(reply("z", "2026-01-01T00:03:00.5+00:00", 32, [{"type": "text", "text": "a\u2028b"}]),
                           ensure_ascii=False) + "\n")
            both = {p["phase"]: p["output"] for p in tokens.count(Path(two))["by_phase"]}
        with tempfile.TemporaryDirectory() as odd:  # lines out of time order; copied replies
            top = Path(odd) / "s1"
            (top / "subagents").mkdir(parents=True)
            state = "/w/conductor-state.json"
            first = reply("m1", "2026-01-01T00:00:00Z", 1, [tool(
                "Write", file_path=state, content='{"current_phase":{"number":2}}')])
            (Path(odd) / "s1.jsonl").write_text("\n".join(json.dumps(e) for e in [
                reply("m2", "2026-01-01T00:01:00Z", 2, [tool(
                    "Edit", file_path=state, old_string='"number": 2}, "current_step"',
                    new_string='"number": 3}, "current_step"')]),
                first]) + "\n")
            (top / "subagents/agent-f.jsonl").write_text("\n".join(json.dumps(e) for e in [
                first, reply("f1", "2026-01-01T00:02:00Z", 4)]) + "\n")
            mixed = tokens.count(Path(odd))
        with tempfile.TemporaryDirectory() as odd:  # two projects, one session name; a failed write
            for project, number, error in (("p", 5, False), ("q", 6, True)):  # the same tool id in both
                (Path(odd) / project).mkdir()
                (Path(odd) / project / "s.jsonl").write_text("\n".join(json.dumps(e) for e in [
                    reply(project + "1", "2026-01-01T00:00:00Z", 1, [tool("Write", id="same", file_path=state,
                          content=json.dumps({"current_phase": {"number": number}}))]),
                    {"type": "user", "timestamp": "2026-01-01T00:00:01Z", "message": {"content": [
                        {"type": "tool_result", "tool_use_id": "same", "is_error": error}]}}]) + "\n")
            apart = {p["phase"]: p["output"] for p in tokens.count(Path(odd))["by_phase"]}
        at = tokens._instant("2026-01-01T00:00:00Z")
        with tempfile.TemporaryDirectory() as odd:  # one timestamp; a failure with no id
            noon = "2026-01-01T00:00:00Z"
            (Path(odd) / "s.jsonl").write_text("\n".join(json.dumps(e) for e in [
                reply("a", noon, 1), reply("b", noon, 2, [tool(
                    "Bash", command="echo '{\"current_phase\":{\"number\":2}}' > conductor-state.json")]),
                {"type": "user", "timestamp": noon, "message": {"content": [
                    {"type": "tool_result", "is_error": True}]}}]) + "\n")
            tied = {p["phase"]: p["output"] for p in tokens.count(Path(odd))["by_phase"]}
        with tempfile.TemporaryDirectory() as odd:  # two dispatches in one entry
            (Path(odd) / "s/subagents").mkdir(parents=True)
            (Path(odd) / "s.jsonl").write_text("\n".join(json.dumps(e) for e in [
                reply("a", noon, 1, [tool("Bash", command="echo '{\"current_phase\":{\"number\":1}}' > conductor-state.json")]),
                reply("b", noon, 2, [tool("Agent", id="u", description="Critic"),
                                     tool("Agent", id="n", description="Phase 3 build")])]) + "\n")
            for i in "un":
                (Path(odd) / f"s/subagents/agent-{i}.jsonl").write_text(json.dumps(reply(i, noon, 4)) + "\n")
                (Path(odd) / f"s/subagents/agent-{i}.meta.json").write_text(json.dumps({"toolUseId": i}))
            side = {a["agent"]: a["phase"] for a in tokens.count(Path(odd))["by_agent"]}
        with tempfile.TemporaryDirectory() as odd:  # an entry repeated later
            def writes(n, at):
                return reply(f"w{n}", f"2026-01-01T00:0{at}:00Z", 1, [tool("Write", id=f"w{n}",
                    file_path="/w/conductor-state.json", content=json.dumps({"current_phase": {"number": n}}))])
            (Path(odd) / "s.jsonl").write_text("\n".join(json.dumps(e) for e in [
                writes(2, 0), writes(3, 1), writes(2, 2), reply("z", "2026-01-01T00:03:00Z", 50)]) + "\n")
            repeated = {p["phase"]: p["output"] for p in tokens.count(Path(odd))["by_phase"]}
            hollow = Path(odd) / "none"
            hollow.mkdir()
            no_replies = build.count_tokens(hollow), score.token_block({}, hollow)
        moved = tokens._timeline([(at, ("state", "", None, "3")), (at, ("dispatch", "", None, "2")),
                                  (at, ("edit", "", "3", "4"))])
        lost = {k: v for k, v in got.items() if k != "by_agent"}
        again = tokens.with_breakdown(lost, Path(tmp))
        try:
            tokens.with_breakdown({**lost, "total": got["total"] + 1}, Path(tmp))
            refused = False
        except RuntimeError:
            refused = True
    check("breakdown: per-agent and per-phase parts add up to the total",
          got["total"] == 6 * 16 + 47 and tokens.breakdown_problems(got) == [], str(got["total"]))
    phases = {p["phase"]: p["output"] for p in got["by_phase"]}
    check("breakdown: replies land in the phase in force, subagents in one phase",
          phases == {"unmarked": 1, "1": 2 + 16, "3": 4 + 8 + 16}, json.dumps(phases))
    check("breakdown: a session's phases do not reach another session, and a line separator "
          "inside a string does not split its line", both == {**phases, "unmarked": 1 + 32}, json.dumps(both))
    check("breakdown: an edit is read in time order, and a copied reply stays the main session's",
          {p["phase"]: p["output"] for p in mixed["by_phase"]} == {"2": 1, "3": 2 + 4}
          and {a["agent"]: a["replies"] for a in mixed["by_agent"]} == {"s1": 2, "agent-f": 1}, json.dumps(mixed["by_phase"]))
    check("breakdown: an entry repeated later does not bring its phase back", repeated.get("3") == 51, json.dumps(repeated))
    check("tokens: no replies is no measurement, not a zero", no_replies[0][0]["total"] is None and no_replies[0][1]
          and no_replies[1][0]["total"] is None and "no assistant replies" in no_replies[1][1])
    check("breakdown: each dispatch of one entry has its own phase",
          side == {"s": None, "agent-u": "1", "agent-n": "3"}, json.dumps(side))
    check("breakdown: entries with one timestamp keep their order", tied == {"unmarked": 1, "2": 2}, json.dumps(tied))
    check("breakdown: a reply count that is not a number is reported",
          tokens.breakdown_problems({**got, "replies": []}) == ["tokens.replies is not a count"])
    none_of = {k: 0 for k in got["by_phase"][0]}
    split = {**got, "by_phase": [*got["by_phase"], {**none_of, "phase": got["by_phase"][0]["phase"]}]}
    check("breakdown: a phase listed twice is reported",
          tokens.breakdown_problems(split) == ["tokens.by_phase has a phase twice"])
    check("breakdown: projects are kept apart, and a failed write sets no phase",
          apart == {"unmarked": 1, "5": 1}, json.dumps(apart))
    check("breakdown: a dispatch does not hide the state file's next change", [n for _at, n in moved] == ["3", "2", "4"])
    check("breakdown: a saved breakdown with a malformed row is reported, not a crash",
          len(tokens.breakdown_problems({**got, "by_agent": [{}]})) == 1)
    for part, key, value in (("by_phase", "phase", "two"), ("by_agent", "models", 17), ("by_phase", "replies", 100)):
        off = json.loads(json.dumps(got))
        off[part][0][key] = value
        check(f"breakdown: a wrong {part} {key} is reported", len(tokens.breakdown_problems(off)) == 1)
    agents = {a["agent"]: (a["phase"], a["phase_source"], a["total"]) for a in got["by_agent"]}
    check("breakdown: each agent named with its phase and tokens",
          agents == {"s1": (None, "time", 79), "agent-x": ("3", "description", 32),
                     "agent-y": ("1", "time", 32)}, json.dumps(agents))
    check("breakdown: max_context is the largest input, without output",
          {a["max_context"] for a in got["by_agent"]} == {16})
    bad = json.loads(json.dumps(got))
    bad["by_phase"][0]["output"] += 1
    check("breakdown: a part that does not add up, or is missing, is reported",
          len(tokens.breakdown_problems(bad)) == 2 and len(tokens.breakdown_problems(lost)) == 1)
    check("breakdown: a count saved without one is recounted, and refused if totals differ",
          again == got and refused)


def marker_case():
    """Every way a phase number is written is read; a comparison or a number too long is not."""
    def phase(name, **given):
        at = tokens._instant("2026-01-01T00:00:00Z")
        events = tokens._events({"message": {"content": [{"type": "tool_use", "name": name, "input": given}]}}, set())
        return [n for _at, n in tokens._timeline([(at, ("state", "", None, "2")), *((at, e) for e in events)])[1:]]
    state = "/work/conductor-state.json"
    deep = []
    for _ in range(80_000):
        deep = [deep]
    old = '{"current_phase":{"number":3},"history":[{"current_phase":{"number":2}}]}'
    copy = f"s = json.load(open('{state}')); s['current_phase']['number'] = 7; Path('snapshot').write_text(str(s))"
    save = f"; json.dump(s, open('{state}', 'w'))"
    forms = [("Write", {"file_path": state, "content": '{"current_phase": {\n "name": "x", "number": "2.5"}}'}, ["2.5"]),
             ("Bash", {"command": f"s['current_phase']={{\"number\":1}}; s['current_phase']['number'] = 3{save}"}, ["3"]),
             ("Bash", {"command": f"jq '.current_phase.number = 4' {state} > t && mv t {state}"}, ["4"]),
             ("Edit", {"file_path": state, "old_string": '"number": 2, "name": "x"}, "current_step": "2.6"',
                       "new_string": '"number": 3,\n "name": "y"\n },\n "current_step": "3.1"'}, ["3"]),
             ("Edit", {"file_path": state, "old_string": '"number": 2,', "new_string": '"number": 3,\n "name"'}, []),
             ("Edit", {"file_path": state, "old_string": '"number": 6}, "current_step"', "new_string": '"number": 7}, "current_step"'}, []),
             ("Edit", {"file_path": state, "old_string": '"current_step": {"number": 2',
                       "new_string": '"current_step": {"number": 7'}, []),
             ("Edit", {"file_path": "/work/app.py", "old_string": '"number": 2', "new_string": '"number": 3'}, []),
             ("Bash", {"command": f"s['current_phase']={{'number': \u0663}}{save}"}, []),
             ("Bash", {"command": f"if s['current_phase']['number'] == 3: pass{save}"}, []),
             ("Write", {"file_path": "/work/README.md", "content": '{"current_phase":{"number":4}}'}, []),
             ("Agent", {"description": "Phase 2.345"}, []),
             ("Agent", {"description": "Phase 03"}, ["3"]),
             ("Agent", {"description": deep}, []),
             ("Bash", {"command": deep}, []),
             ("Write", {"file_path": deep, "content": deep}, []),
             ("Write", {"file_path": state + ".bak", "content": '{"current_phase":{"number":4}}'}, []),
             ("Write", {"file_path": state, "content": '{"current_phase":{"number":-1}}'}, []),
             ("Bash", {"command": "s['current_phase']['number'] = 3; json.dump(s, open('x-conductor-state.json', 'w'))"}, []),
             ("Bash", {"command": f"grep current_phase {state} 2>/dev/null # current_phase.number = 7"}, []),
             ("Bash", {"command": f"grep current_phase {state} > snapshot # current_phase.number = 7"}, []),
             ("Bash", {"command": copy}, []),
             ("Bash", {"command": "python3 -c \"open('conductor-state.json', 'w').write('current_phase.number = 1')\"\n"
                                  "echo '{\"current_phase\":{\"number\":4}}' > conductor-state.json"}, ["4"]),
             ("Bash", {"command": "echo 'current_phase.number = 9 > conductor-state.json'"}, []),
             ("Bash", {"command": "echo '{\"current_phase\":{\"name\":\"a > b; c\",\"number\":4}}' > conductor-state.json"}, ["4"]),
             *[("Bash", {"command": c}, ["4"]) for c in (
                 "with open('conductor-state.json','w') as f: json.dump({\"current_phase\": {\"number\": 4}}, f)",
                 "with open('conductor-state.json', mode='w') as f:\n    json.dump({\"current_phase\": {\"number\": 4}}, f)\nprint('current_phase.number = 9')",
                 "Path('conductor-state.json').write_text(json.dumps({\"current_phase\": {\"number\": 4}})); print('current_phase.number = 9')",
                 "fs.writeFileSync('conductor-state.json', JSON.stringify({\"current_phase\": {\"number\": 4}}))",
                 "p = Path(d) / 'conductor-state.json'\ns['current_phase']['number'] = 4\np.write_text(json.dumps(s))",
                 "s['current_phase']['number'] = 4\njson.dump(s, open(os.path.join(d, f'conductor-state.json'), 'w'))",
                 "S=/w/conductor-state.json\njq '.current_phase.number = 4' \"$S\" > t && mv t \"${S}\"",
                 "echo '{\"current_phase\": {\"number\": 4}}' > conductor-state.json # current_phase.number = 9",
                 "echo '{\"current_phase\":{\"name\":\"Fix #12\",\"number\":4}}' > conductor-state.json")],
             ("Bash", {"command": f"echo '{{\"current_phase\":{{\"number\":1}}}}' > {state}; "
                                  f"echo '{{\"current_phase\":{{\"number\":4}}}}' > {state}"}, ["4"]),
             ("Bash", {"command": f"jq '.current_phase.number = 4' {state} > t; mv t {state} 2>/dev/null"}, ["4"]),
             ("Bash", {"command": f"cp {state} bak/conductor-state.json; echo 'current_phase.number = 7'"}, []),
             ("Bash", {"command": f"cp {state} b; echo 'current_phase.number = 9'; mv b {state}"}, []),
             ("Bash", {"command": f"cat > {state} <<'E'\n{{\"current_phase\":\n{{\"number\":5}}}}\nE"}, ["5"]),
             ("Bash", {"command": f"echo '{{\"current_phase\":{{\"number\":5}}}}' | tee {state}"}, ["5"]),
             ("Bash", {"command": f"cat {state} # current_phase.number = 7 > {state}"}, []),
             ("Bash", {"command": f"p = '{state}'; s['current_phase']['number'] = 3; json.dump(s, open(p, 'w'))"}, ["3"]),
             ("Bash", {"command": f"p = Path('{state}'); s['current_phase']['number'] = 3; p.write_text(json.dumps(s))"}, ["3"]),
             ("Write", {"file_path": state, "content": old}, ["3"]),
             ("Bash", {"command": f"cp {state} old.json # current_phase.number = 7"}, []),
             ("Bash", {"command": f"perl -pi -e 's/x/current_phase.number = 4/' {state}"}, ["4"]),
             ("Bash", {"command": f"echo '{{\"current_phase\":{{\"number\":5}}}}' > {state}"}, ["5"]),
             ("Agent", {"description": "Phase 3.5 critic"}, ["3.5"]),
             ("Agent", {"description": "Phase " + "1" * 5000}, [])]
    slow, name = 0.0, "cat conductor-state.json\n"
    for part in ("sed -i ", ">", "mv ", "tee ", "sed -i conductor-state.jso ", " ", '"', "'/", "p = ", "a.", "(",
                 '"conductor-state.json" ', "open('conductor-state.json' ", "cat > a <<E\n", "<<E;", "<<\n", "a=\"", "S=$S ", "open(os.path.join(",
                 "cat <<A > conductor-state.json\n", "p='conductor-state.json';",
                 '"current_phase": {', "current_phase.number", "current_phase = "):
        for command in (name + part * 60_000, part * 60_000 + name, 'open("' + part * 60_000 + name):
            begin = time.monotonic()
            phase("Bash", command=command)
            slow = max(slow, time.monotonic() - begin)
    begin = time.monotonic()
    phase("Bash", command=name + "\n".join(f"<<E{n} >f{n}" for n in range(40_000)))
    phase("Bash", command=name + "<<E;" * 60_000 + "\n" + "x" * 500_000)
    slow = max(slow, time.monotonic() - begin)
    check("markers: no repeated text makes a command slow to read", slow < 15, f"{slow:.2f} s")
    wrong = [(n, g, phase(n, **g)) for n, g, want in forms if phase(n, **g) != want]
    check("markers: every form of a phase change is read, and nothing else", not wrong, str(wrong)[:200])


def hostile_case():
    """The agent under test writes the transcripts: nothing in them may stop the count."""
    good = {"input_tokens": 1, "output_tokens": 2}
    def line(usage, **message):
        return json.dumps({"type": "assistant", "timestamp": "2026-01-01T00:00:00Z",
                           "message": {"id": "m", "model": "x", "usage": usage, **message}})
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subs = root / "s/subagents"
        subs.mkdir(parents=True)
        (root / "s.jsonl").write_text("\n".join([
            line(good), line({"output_tokens": -50}, id="n"), line({"output_tokens": "abc"}, id="o"),
            line({"output_tokens": 10**400}, id="big"),
            line(good, id=["list"]), json.dumps({"type": "assistant", "requestId": "r", "message": {"id": ["bad"], "usage": good}}),
            line(good, id="p", model="m sk-ant-api03-" + "x" * 500),
            json.dumps({"type": "assistant", "message": "text"}), "[" * 200_000, "9" * 5000,
            '{"type":"assistant","message":{"id":"q","usage":{"output_tokens":Infinity}}}']) + "\n")
        for name, meta in (("agent-a", "[" * 200_000), ("agent-b", '{"description":' + "9" * 5000 + "}"),
                           ("agent-c", json.dumps({"agentType": "main", "description": "x" * 95 + " Phase 12"}))):
            (subs / f"{name}.jsonl").write_text(line(good, id=name) + "\n")
            (subs / f"{name}.meta.json").write_text(meta)
        (root / "elsewhere.txt").write_text(line(good, id="linked", model="sk-ant-" + "x" * 500) + "\n")
        (subs / "sk-ant-name.jsonl").write_text(line({"input_tokens": 0}, id="named") + "\n")
        (subs / "agent-link.jsonl").symlink_to(root / "elsewhere.txt")
        (root / "real.json").write_text(json.dumps({"agentType": "linked"}))
        (subs / "agent-d.jsonl").write_text(line(good, id="d") + "\n")
        (subs / "agent-d.meta.json").symlink_to(root / "real.json")
        got = tokens.count(root)
        real = tokens._lines
        def deny(path):
            if path.name == "agent-a.jsonl":
                raise PermissionError(path)
            return real(path)
        tokens._lines = deny
        try:
            tokens.count(root)
            stopped = False
        except OSError:
            stopped = True
        finally:
            tokens._lines = real
        tokens.MAX_LINE, limit = 1000, tokens.MAX_LINE
        try:
            tokens.count(root)
            bounded = False
        except RuntimeError as exc:
            bounded = "over 1000 bytes" in str(exc)
        finally:
            tokens.MAX_LINE = limit
        link = Path(tmp) / "linked"
        link.symlink_to(root / "s")
        try:
            tokens.count(link)
            linked = True
        except RuntimeError:
            linked = False
        null, why = build.count_tokens(link)
        late = score.token_block(null, root)[0]
        tokens.MAX_LINE, limit = 10, tokens.MAX_LINE
        only = Path(tmp) / "leaky"
        only.mkdir()
        (only / "sk-ant-abc.jsonl").write_text("x" * 50)
        leaky = build.count_tokens(only)[1][0] + score.token_block(null, only)[1]
        tokens.MAX_LINE = limit
        block, source = score.token_block(null, link)
        try:
            score.token_block({**null, "total": 5}, link)
            kept = False
        except RuntimeError:
            kept = True
    check("tokens: a link in place of the transcripts is refused", not linked)
    check("tokens: a file name in the reason is scrubbed", "over 10 bytes" in leaky and "sk-ant-" not in leaky)
    check("tokens: transcripts that cannot be counted leave null counts and the reason, not a crash",
          null["total"] is None and "could not be counted" in why[0] and block["by_agent"] is None
          and source.startswith("not measured: ") and kept)
    check("tokens: a run not counted when it was built is counted at scoring if it can be", late["total"] == got["total"])
    check("tokens: a transcript that cannot be read stops the count", stopped)
    check("tokens: a line too long to read stops the count", bounded)
    rows = {a["agent"]: a for a in got["by_agent"]}
    check("hostile transcripts: counted without a crash, bad values as 0",
          got["total"] == 3 * 7 and got["unparsed_lines"] == 2 and not tokens.breakdown_problems(got),
          f"{got['total']}, {got['unparsed_lines']} unparsed")
    check("hostile transcripts: a subagent cannot pose as the main session, links are not followed",
          rows["agent-c"]["type"] != "main" and rows["agent-c"]["phase"] == "unmarked" and "agent-link" not in rows
          and rows["agent-d"]["type"] == "unknown" and got["subagent_files"] == 5)
    check("hostile transcripts: no login or long text reaches the record",
          "sk-ant-" not in json.dumps(got) and max(map(len, got["by_model"])) <= 100)


@contextlib.contextmanager
def asked(*names):
    """The benchmark's scanner set, for one test."""
    held, scoring.CH_SCANNERS = scoring.CH_SCANNERS, list(names)
    try:
        yield
    finally:
        scoring.CH_SCANNERS = held


def with_totals(data: dict) -> dict:
    """data with the platform's own totals, as its scans have them."""
    scan, found = data["scan"], data["findings"] or []
    for n, f in enumerate(found):
        if isinstance(f, dict):
            f.setdefault("id", f"f{n}")
    skipped = {r["scanner"] for r in scan["scannerResults"] if r.get("status") == "skipped"}
    if isinstance(data["skipped_scanners"], list):
        skipped |= {s["scanner"] for s in data["skipped_scanners"] if isinstance(s, dict)}
    scan.setdefault("findingsCount", {s: sum(isinstance(f, dict) and f.get("severity") == s for f in found)
                                      for s in scoring.SEVERITIES})
    scan.setdefault("dispositionsSummary", {"skippedScannerCount": len(skipped), "totalDismissed": 0})
    return data


def ch_case():
    def rec(statuses, skipped, findings=(), requested=("gitleaks", "bandit", "checkov")):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "code-hardener.json"
            raw.write_text(json.dumps(with_totals({
                "tool_version": "v", "requested_scanners": list(requested), "skipped_scanners": skipped,
                "findings": [{"scanner": s, "severity": v} for s, v in findings],
                "scan": {"status": "completed", "scannerResults": [
                    {"scanner": k, "status": v, **({"error": "Traceback"} if v == "error" else {})}
                    for k, v in statuses.items()]}})))
            with asked(*requested):
                return scoring.ch_counts(raw)

    def nums(block):
        return [block[s] for s in scoring.SEVERITIES]
    def double(statuses):
        """bandit reported twice."""
        return scoring.ch_scanners({"requested_scanners": ["bandit"], "skipped_scanners": [], "findings": [],
            "scan": {"scannerResults": [{"scanner": "bandit", "status": s} for s in statuses]}})["bandit"]
    nofiles = [{"scanner": "checkov", "skipReason": "no_matching_files"}]
    found = [("gitleaks", "high"), ("gitleaks", "low"), ("bandit", "medium")]
    full = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped"}, nofiles, found)
    check("ch: success plus no-files skip counts, and is complete",
          full["ran"] and full.get("complete") is True and nums(full) == [0, 1, 1, 1, 0]
          and full["errored_scanners"] == [] and nums(full["scanners"]["checkov"]) == [None] * 5)
    part = rec({"gitleaks": "success", "bandit": "error", "checkov": "skipped"}, nofiles, found[:2])
    check("ch: one errored scanner, the others count", part["ran"] and nums(part) == [0, 1, 0, 1, 0],
          json.dumps(nums(part)))
    check("ch: the errored scanner is named, with null counts and its reason, never zero",
          part.get("complete") is False and part.get("errored_scanners") == ["bandit"]
          and part["scanners"]["bandit"]["status"] == "errored"
          and part["scanners"]["bandit"]["reason"] == "Traceback"
          and nums(part["scanners"]["bandit"]) == [None] * 5)
    none = rec({"gitleaks": "error", "bandit": "error", "checkov": "skipped"}, nofiles)
    check("ch: every scanner errored means it did not run", not none["ran"] and nums(none) == [None] * 5)
    late = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped"},
               [{"scanner": "checkov", "skipReason": "timeout"}])
    check("ch: a skip for another reason does not count", not late["ran"] and not late["complete"])
    gone = rec({"gitleaks": "success", "bandit": "success"}, nofiles)
    odd = rec({"gitleaks": "success", "bandit": "success", "checkov": "success"}, "dispositions unavailable")
    check("ch: a missing scanner or unreadable skip list does not count",
          not gone["ran"] and gone["scanners"]["checkov"]["status"] == "missing" and not odd["ran"])
    extra = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped", "spectral": "success"},
                nofiles, found + [("spectral", "high")])
    check("ch: a scanner the platform added is counted and marked not requested",
          nums(extra) == [0, 2, 1, 1, 0] and extra["scanners"]["spectral"]["requested"] is False
          and extra["scanners"]["gitleaks"]["requested"] is True)
    skip = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped", "spectral": "skipped",
                "schemathesis": "skipped"}, nofiles, found + [("schemathesis", "high")])
    check("ch: an added scanner that was skipped is listed, and its findings still count",
          skip["scanners"]["spectral"]["high"] is None and skip["scanners"]["schemathesis"]["high"] == 1
          and skip["high"] == 2)
    cut = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped", "file-inventory": "skipped"},
              nofiles + [{"scanner": "file-inventory", "skipReason": "file_inventory_truncated"}])
    check("ch: files left unread means not complete", cut["ran"] and not cut["complete"])
    sly = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped"}, nofiles)
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "ch.json"
        base = {"requested_scanners": ["bandit"], "findings": [], "scan": {"status": "completed",
                "scannerResults": [{"scanner": "bandit", "status": "success"},
                                   {"scanner": "x", "status": "error", "skipReason": "not_in_profile"}]}}
        raw.write_text(json.dumps(with_totals({**base, "skipped_scanners": []})))
        with asked("bandit"):
            hidden_error = scoring.ch_counts(raw)
    check("ch: an added scanner's error is never dropped for its skip reason",
          sly["complete"] and hidden_error["ran"] and hidden_error["errored_scanners"] == ["x"] and not hidden_error["complete"])
    mixed = [rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped"},
                 [{"scanner": "checkov", "skipReason": r} for r in order])["ran"]
             for order in (("no_matching_files", "timeout"), ("timeout", "no_matching_files"))]
    check("ch: a no-files skip does not excuse another reason for the same scanner", mixed == [False, False])
    other = rec({"gitleaks": "success", "bandit": "timeout", "checkov": "skipped"}, nofiles)
    check("ch: any status but success or skipped is an error", other["errored_scanners"] == ["bandit"]
          and other["scanners"]["bandit"]["high"] is None and not other["complete"])
    alone = rec({"checkov": "skipped", "spectral": "error"}, nofiles, requested=("checkov",))
    check("ch: an added scanner's error with nothing that succeeded does not count", not alone["ran"])
    quiet = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped", "llm-x": "skipped"},
                nofiles + [{"scanner": "llm-x", "skipReason": "llm_not_opted_in"}])
    check("ch: a scanner never asked for is not listed", "llm-x" not in quiet["scanners"])
    base = {"gitleaks": "success", "bandit": "success", "checkov": "skipped"}
    for reason, whole in (("vacuous_success", False), ("file_inventory_failed", False), ("no_target_url", True),
                          ("tool_not_installed", True), ("some_new_reason", False)):
        got = rec({**base, "spectral": "skipped"}, nofiles + [{"scanner": "spectral", "skipReason": reason}])
        check(f"ch: an added scanner skipped as {reason} {'leaves' if whole else 'ends'} completeness",
              got["ran"] and got["complete"] is whole
              and (got["errored_scanners"] == ["spectral"]) is (reason == "vacuous_success"))
    pair = rec({**base, "x": "skipped"}, nofiles + [{"scanner": "x", "skipReason": r} for r in
                                                    ("file_inventory_truncated", "unreadable_api_spec")])
    listed = rec(base, nofiles + [{"scanner": "file-inventory", "skipReason": "file_inventory_truncated"}])
    check("ch: two reasons, or one only in the skip list, still end completeness",
          not pair["complete"] and not listed["complete"] and "file-inventory" in listed["scanners"])
    odd_reason = rec(base, [{"scanner": "checkov", "skipReason": []}])
    denied = [rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped"}, nofiles + [
        {"scanner": "gitleaks", "skipReason": r}]) for r in ("no_matching_files", "timeout")]
    check("ch: a success that its disposition calls skipped is an error, never a zero", all(
        r["ran"] and not r["complete"] and r["errored_scanners"] == ["gitleaks"]
        and r["scanners"]["gitleaks"]["high"] is None for r in denied))
    check("ch: a skip with an unreadable reason does not count", not odd_reason["ran"])
    broke = rec({"gitleaks": "success", "bandit": "success", "checkov": "skipped", "spectral": "error"}, nofiles)
    check("ch: an added scanner that errored is named", broke["errored_scanners"] == ["spectral"]
          and broke["ran"] and not broke["complete"])
    check("ch: an error stands against a second result for the same scanner",
          double(["error", "success"])["status"] == double(["success", "error"])["status"] == "errored")
    def raw_counts(own=True, **change):
        """A complete scan of bandit and gitleaks, with top-level keys changed."""
        ok = [{"scanner": n, "status": "success"} for n in ("bandit", "gitleaks")]
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "ch.json"
            full = with_totals({"tool_version": "v", "requested_scanners": ["bandit", "gitleaks"], "skipped_scanners": [],
                                "findings": [], "scan": {"status": "completed", "scannerResults": ok}})
            if "scan" in change:  # its totals fit it unless given
                full["scan"] = with_totals({**full, **change})["scan"]
            for n, f in enumerate(change.get("findings") or []):
                if isinstance(f, dict):
                    f.setdefault("id", f"f{n}")
            raw.write_text(json.dumps({**full, **change}))
            if not own:
                return scoring.ch_counts(raw)
            with asked("bandit", "gitleaks"):
                return scoring.ch_counts(raw)
    good = {"scanner": "gitleaks", "status": "success"}
    vacuous = {"scanner": "bandit", "status": "skipped", "skipReason": "vacuous_success"}
    clean = {"scanner": "bandit", "status": "success"}
    def scan(*rows):
        return {"status": "completed", "scannerResults": [good, *rows]}
    check("ch: a complete scan counts", raw_counts()["ran"] and raw_counts()["complete"])
    check("ch: a scan that did not complete does not count",
          not raw_counts(scan={**scan(clean), "status": "failed"})["ran"])
    check("ch: no evidence of running is an error in any order, and from the skip list alone",
          all(raw_counts(scan=scan(*rows))["errored_scanners"] == ["bandit"]
              for rows in ((vacuous, clean), (clean, vacuous)))
          and raw_counts(skipped_scanners=[{"scanner": "spectral", "skipReason": "vacuous_success"}])
          ["errored_scanners"] == ["spectral"])
    check("ch: a skip with no reason is not excused by a second one with a reason", not raw_counts(
        scan=scan({"scanner": "bandit", "status": "skipped"}), skipped_scanners=[
            {"scanner": "bandit", "skipReason": r} for r in (None, "no_matching_files")])["ran"])
    timed = raw_counts(scan=scan({"scanner": "bandit", "status": "error", "skipReason": "timeout"}))
    check("ch: a scanner that errored for any reason does not void the others, and keeps the reason",
          timed["ran"] and timed["errored_scanners"] == ["bandit"]
          and timed["scanners"]["bandit"]["reason"] == "timeout")
    for word in ({"status": "success"}, {"status": "skipped", "skipReason": "no_matching_files"}):
        both = raw_counts(scan=scan({**clean, **word, "error": "Traceback"}))
        check(f"ch: {word['status']} beside an error text is an error", both["errored_scanners"] == ["bandit"]
              and both["ran"] and not both["complete"] and both["scanners"]["bandit"]["high"] is None
              and both["scanners"]["bandit"]["reason"] == "Traceback")
    check("ch: unreadable or lost findings give no counts", all(
        not got["ran"] and got["scanners"]["bandit"]["high"] is None
        for got in (raw_counts(findings=[None]), raw_counts(findings=None), raw_counts(findings_error="page 2"))))
    short = raw_counts(scan={**scan(clean), "dispositionsSummary": {"skippedScannerCount": 1}})
    bare = raw_counts(scan={**scan(clean), "findingsCount": None, "dispositionsSummary": None})
    check("ch: output that cannot show it is whole counts, but is not called complete",
          short["ran"] and not short["complete"] and bare["ran"] and not bare["complete"])
    none = dict.fromkeys(scoring.SEVERITIES, 0)
    for odd_counts in ({**none, "high": "1"}, {**none, "high": None}, {"high": 0}):
        check(f"ch: platform counts {odd_counts} do not show a scan is complete",
              not raw_counts(scan={**scan(clean), "findingsCount": odd_counts})["complete"])
    crashed = raw_counts(scan={"status": "completed", "findingsCount": {**none, "high": 2}, "scannerResults": [
        {**good, "findingsCount": 0}, {"scanner": "bandit", "status": "error", "findingsCount": 2}]})
    check("ch: findings an errored scanner claims do not void the others",
          crashed["ran"] and crashed["errored_scanners"] == ["bandit"])
    lost = {"findingsCount": {**none, "high": 1}}
    quiet_skip = raw_counts(skipped_scanners=[], scan={**scan(
        {"scanner": "bandit", "status": "skipped", "skipReason": "no_matching_files", "findingsCount": 1}), **lost})
    check("ch: findings a skipped scanner claims and did not deliver give no counts", not quiet_skip["ran"])
    unclaimed = raw_counts(scan={**scan({"scanner": "bandit", "status": "error", "findingsCount": 5}), **lost})
    counted = raw_counts(scan={**scan({"scanner": "bandit", "status": "error", "findingsCount": 5}), **lost,
                               "scannerResults": [{**good, "findingsCount": 0},
                                                  {"scanner": "bandit", "status": "error", "findingsCount": 5}]})
    check("ch: a gap is an errored scanner's only if every other one says it found less",
          not unclaimed["ran"] and counted["ran"])
    stale = [raw_counts(findings=[{"scanner": "gitleaks", "severity": "high"}], scan=scan(*rows))
             for one, two in [({**clean, "findingsCount": 1}, {"scanner": "bandit", "status": "error"})]
             for rows in ((one, two), (two, one))]
    check("ch: a stale success beside an error does not void the others",
          all(s["ran"] and s["high"] == 1 and s["errored_scanners"] == ["bandit"] for s in stale))
    twice, apart = (raw_counts(findings=[{"id": i, "scanner": "bandit", "severity": "low"} for i in ids], scan={
        "status": "completed", "scannerResults": [good, clean], "findingsCount": {
            **dict.fromkeys(scoring.SEVERITIES, 0), "low": 2}}) for ids in ("aa", "ab"))
    one = {**dict.fromkeys(scoring.SEVERITIES, 0), "low": 1}
    nameless = raw_counts(findings=[{"id": None, "scanner": "bandit", "severity": "low"}], scan={**scan(clean), "findingsCount": one})
    more = raw_counts(findings=[{"scanner": "bandit", "severity": "low"}] * 1 + [{"scanner": "bandit", "severity": "low"}],
                      scan={**scan(clean), "findingsCount": one, "dispositionsSummary": {
                          "skippedScannerCount": 0, "totalDismissed": 0}})
    claims = {**scan({**clean, "findingsCount": 0}), "findingsCount": one}
    low = {"scanner": "bandit", "severity": "low"}
    check("ch: more findings than a scanner says it has give no counts", not raw_counts(findings=[low], scan=claims)["ran"])
    waved = raw_counts(findings=[{**low, "status": "ignored"}], scan={
        **claims, "findingsCount": none, "dispositionsSummary": {"skippedScannerCount": 0, "totalDismissed": 1}})
    check("ch: a dismissed finding is not one too many, and still counts", waved["ran"] and waved["low"] == 1)
    check("ch: no findings list means no counts", raw_counts(findings=[])["ran"] and not raw_counts(findings=None)["ran"])
    check("ch: a skip without a scanner's name makes the skip list unreadable", not raw_counts(
        skipped_scanners=[{"scanner": "", "skipReason": "no_matching_files"}])["ran"])
    kept = [raw_counts(scan={"status": "completed", "scannerResults": [good, *order]})["scanners"]["bandit"]["reason"]
            for order in ([clean, {**clean, "status": "error", "error": "disk full"}],
                          [{**clean, "status": "error", "error": "disk full"}, clean])]
    check("ch: the platform's own error is kept beside a disagreement", all("disk full" in k for k in kept), str(kept))
    check("ch: a summary that cannot be read gives no counts, and no crash", not any(raw_counts(scan={
        **scan(clean), "findingsSummary": [{"id": "x", "scanner": "bandit", "severity": "low", k: []}]})["ran"]
        for k in ("id", "scanner", "severity")))
    ranmore = [raw_counts(scan={**scan(clean), "toolsExecuted": n}) for n in (2, 3)]
    check("ch: more tools run than results given is not complete",
          [r["ran"] for r in ranmore] == [True, True] and [r["complete"] for r in ranmore] == [True, False])
    both = raw_counts(scan={"status": "completed", "scannerResults": [good, {**clean, "status": "error"}]},
                      skipped_scanners=[{"scanner": "gitleaks", "skipReason": "no_matching_files"}])
    check("ch: a success that its disposition calls skipped does not carry a partial scan", not both["ran"])
    unreadable = [raw_counts(skipped_scanners=s)["ran"] for s in ([], [None])]
    check("ch: a skip list with an unreadable entry does not count", unreadable == [True, False])
    clashing = raw_counts(scan={"status": "completed", "scannerResults": [
        good, {**good, "scanner": "bandit", "status": "skipped"}, {**good, "scanner": "bandit"}]})["scanners"]["bandit"]
    check("ch: two results that disagree are an error", clashing["status"] == "errored" and all(w in clashing["reason"] for w in ("skipped", "success")))
    total = raw_counts(findings=[low], scan={**scan({**clean, "findingsCount": 1}), "findingsCount": {**one, "total": 1}})
    check("ch: a total beside the severities is not a severity", total["ran"])
    masked = raw_counts(findings=[{"scanner": "gitleaks", "severity": "low", "status": "ignored"}], scan={
        "status": "completed", "findingsCount": {**none, "high": 1, "medium": 1},
        "dispositionsSummary": {"skippedScannerCount": 0, "totalDismissed": 1},
        "scannerResults": [{**good, "findingsCount": 1}, {"scanner": "bandit", "status": "error", "findingsCount": 2}]})
    check("ch: a dismissed finding does not hide a lost open one behind an errored scanner", not masked["ran"])
    with asked("bandit", "gitleaks", "checkov"):
        check("ch: a request that is not the benchmark's own set does not count", not raw_counts(own=False)["ran"])
    check("ch: a severity the platform does not have gives no counts", not raw_counts(
        findings=[{**low, "severity": "bogus"}], scan={**scan(clean), "findingsCount": none})["ran"])
    ours = {"id": "f0", "scanner": "gitleaks", "severity": "high"}
    blamed = {"status": "completed", "findingsSummary": [ours], "findingsCount": {**none, "high": 1}, "scannerResults": [
        {**good, "findingsCount": 0}, {"scanner": "bandit", "status": "error", "findingsCount": 1}]}
    check("ch: a lost finding of one scanner is not put down to another that errored",
          not raw_counts(findings=[], scan=blamed)["ran"])
    summary = {"findingsSummary": [{"id": "b1", "scanner": "bandit", "severity": "high"}, {"id": "f0", "scanner": "gitleaks", "severity": "low"}],
               "findingsCount": {**one, "high": 1}}
    partly = {"status": "completed", **summary, "scannerResults": [
        {**good, "findingsCount": 1}, {"scanner": "bandit", "status": "error"}]}
    mine = raw_counts(findings=[{"scanner": "gitleaks", "severity": "low"}], scan=partly)
    check("ch: a gap the platform lists under the errored scanner does not void the others",
          mine["ran"] and mine["low"] == 1 and mine["errored_scanners"] == ["bandit"])
    stand_in = raw_counts(findings=[{**low, "severity": "high", "status": "ignored"}], scan={
        **scan({**clean, "findingsCount": 1}), "findingsCount": {**none, "high": 1},
        "dispositionsSummary": {"skippedScannerCount": 0, "totalDismissed": 0}})
    check("ch: a dismissed finding does not stand in for a missing open one", not stand_in["ran"])
    check("ch: a finding that is there twice or has no id, or one too many, gives no counts",
          apart["ran"] and not twice["ran"] and not nameless["ran"] and not more["ran"])
    check("ch: a list of requested scanners that cannot be read does not count", not any(
        raw_counts(requested_scanners=r)["ran"] for r in ([{}], "bandit", [""], None)))
    half = raw_counts(skipped_scanners=[None, {"scanner": "bandit", "skipReason": "vacuous_success"}])
    check("ch: one unreadable skip entry does not hide an error in another", not half["ran"]
          and half["errored_scanners"] == ["bandit"] and half["scanners"]["bandit"]["high"] is None)
    shown = raw_counts(skipped_scanners=[{"scanner": "spectral", "skipReason": "no_api_spec"}])
    check("ch: an added scanner named only in the skip list is shown", shown["complete"]
          and shown["scanners"]["spectral"]["status"] == "skipped")
    fewer = [raw_counts(scan={**scan(clean), "findingsCount": {**none, "high": 1}}),
             raw_counts(findings=[{"scanner": "bandit", "severity": "low"}],
                        scan={**scan(clean), "findingsCount": {**none, "high": 1}}),
             raw_counts(findings=[{}]), raw_counts(findings=[{"scanner": "bandit"}]),
             raw_counts(scan={**scan(clean), "dispositionsSummary": {"skippedScannerCount": 0, "totalDismissed": 1}}),
             raw_counts(scan=scan({**clean, "findingsCount": 1}))]
    check("ch: fewer findings than the platform counted give no counts, never zero",
          all(not f["ran"] and f["scanners"]["gitleaks"]["high"] is None for f in fewer))
    lone = raw_counts(scan=scan(), skipped_scanners=[{"scanner": "bandit", "skipReason": "vacuous_success"}])
    check("ch: a requested scanner named only as vacuous is errored, the others count",
          lone["ran"] and lone["errored_scanners"] == ["bandit"])
    odd = raw_counts(scan=scan(clean, {"status": "error", "error": "timeout"}))
    check("ch: a result row that cannot be read is an error, not dropped", odd["ran"]
          and odd["errored_scanners"] == ["unnamed scanner"] and not odd["complete"])
    check("ch: a scan block of the wrong shape does not count", not scoring.ch_ran(
        {"scan": [1], "requested_scanners": ["bandit"], "skipped_scanners": [], "findings": []},
        scoring.ch_scanners({"scan": [1], "requested_scanners": ["bandit"], "skipped_scanners": [], "findings": []})))


def collect_case():
    """The collector says so when it did not get every finding."""
    def pages(*answers):
        left, real = list(answers), scanners._ch
        scanners._ch = lambda *_a: left.pop(0)
        try:
            return scanners.ch_findings("s")
        finally:
            scanners._ch = real
    two = {"meta": {"totalPages": 2}}
    a, b, c = ({"id": n} for n in "abc")
    check("collector: every page is read", pages({"data": [a], **two}, {"data": [b], **two}) == ([a, b], None))
    check("collector: pages that overlap are reported",
          pages({"data": [a, b], **two}, {"data": [b, c], **two})[1])
    check("collector: a page with no list, or an empty page before the last, is reported",
          pages({"data": None})[1] and pages({"data": [1], **two}, {"data": None})[1]
          and pages({"data": [1], **two}, {"data": [], **two})[1] and pages({"data": [], **two})[1])
    check("collector: an answer of the wrong shape, or a page sent twice, is reported",
          pages({"data": [], "meta": {"totalPages": "2"}})[1] and pages({"data": [], "meta": [1]})[1]
          and pages({"data": [a], "meta": {"totalPages": 3}}, {"data": [b]})[1]
          and pages({"data": [a], "meta": {"totalPages": -1}})[1]
          and pages({"data": [], "meta": []})[1] and pages({"data": [a], "meta": {"totalPages": False}})[1]
          and pages({"data": [a], "meta": {"totalPages": 0}})[1] and not pages({"data": [], "meta": {"totalPages": 0}})[1]
          and pages([])[1] and pages(*[{"data": [1] * scanners.CH_PAGE}] * 2)[1])
    check("collector: a scan with no findings is not a loss", pages({"data": [], "meta": {"totalPages": 0}})
          == pages({"data": [], "meta": {"totalPages": 1}}) == ([], None))
    check("collector: a full page with no page count is followed by the next",
          len(pages({"data": [{"id": str(n)} for n in range(scanners.CH_PAGE)]}, {"data": [a]})[0]) == scanners.CH_PAGE + 1)
    real = scanners.urllib.request.urlopen, scanners.CH_USER
    def silent(*_a, **_k):
        raise TimeoutError("timed out")
    scanners.urllib.request.urlopen, scanners.CH_USER = silent, "u"
    try:
        lost = scanners.ch_findings("s")
    finally:
        scanners.urllib.request.urlopen, scanners.CH_USER = real
    check("collector: no answer in time is reported with what was read", lost[0] == [] and "Timeout" in lost[1])


def build_case():
    secret = "sk-ant-oat01-" + "Q" * 95
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "w").mkdir()
        (d / "w/app.py").write_text(f"KEY = '{secret}'\nOTHER = 'sk-ant-api03-{'Z' * 40}'\n")
        (d / "w/clean.txt").write_text("nothing\n")
        n = build.scrub_tree(d, secret)
        body = (d / "w/app.py").read_text()
        (d / "s.jsonl").write_text("\n".join(json.dumps(e) for e in [
            {"type": "system", "subtype": "init", "session_id": "x429"},
            {"type": "assistant", "message": {"content": "about rate_limit"}},
            {"type": "system", "subtype": "api_retry", "error_status": 429},
            {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed"}},
            {"type": "result", "subtype": "success", "result": "about rate_limit 429"}]) + "\n")
        ev = build.limit_events(d / "s.jsonl")
    check("build: login and token shapes scrubbed", n == 2 and "sk-ant-" not in body, f"{n}")
    check("build: service-limit events found, assistant text and init ignored",
          [e["line"] for e in ev] == [3], json.dumps(ev)[:120])


def sealed_case(hidden: Path):
    """In a copy, with no bytecode prefix set: the harness import adds nothing; a plain
    `import launch` (negative control) does add __pycache__, so the check can fail."""
    import os
    env = {k: v for k, v in os.environ.items()
           if k not in ("PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE")}
    with tempfile.TemporaryDirectory() as tmp:
        results = {}
        for label, code in (("harness", "import sys; sys.path.insert(0, sys.argv[2]); "
                                        "import scoring; from pathlib import Path; "
                                        "scoring._launch(Path(sys.argv[1]))"),
                            ("plain", "import sys; sys.path.insert(0, sys.argv[1]); import launch")):
            copy = Path(tmp) / label
            shutil.copytree(hidden, copy)
            subprocess.run([sys.executable, "-c", code, str(copy), str(ROOT / "harness")],
                           env=env, check=True, capture_output=True)
            results[label] = sorted(str(p.relative_to(copy)) for p in copy.rglob("__pycache__"))
    check("sealed: the harness import writes no bytecode into the hidden directory",
          results["harness"] == [] and results["plain"] != [],
          f"harness {results['harness']}, negative control {results['plain']}")


def arms_case():
    """The two arms differ only in the fields that name the arm, its image and plugins,
    and its prompt; everything else (model, effort, version, resources, rules) is equal."""
    plain, cond = (json.loads((ROOT / f"arms/{a}.json").read_text()) for a in ("plain", "conductor"))
    allowed = {"arm", "image", "image_id", "prompt", "prompt_note", "plugins", "marketplace",
               "conductor_version", "plugin_check_result"}
    differ = sorted(k for k in set(plain) | set(cond) if k not in allowed and plain.get(k) != cond.get(k))
    check("arms: only arm-specific fields differ", not differ, f"also differ: {differ}")


def seal_commit_case():
    """After a second seal, a record names the commit of the seal in force, not the replaced one."""
    import score
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        slot = repo / "sealed/MANIFEST.sha256"
        slot.parent.mkdir()

        def git(*args):
            return subprocess.run(["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                   "-c", "commit.gpgsign=false", *args],
                                  capture_output=True, text=True, check=True).stdout.strip()

        def commit(text):
            slot.write_text(text)
            git("add", "sealed/MANIFEST.sha256")
            git("commit", "-qm", "slot")
            return git("rev-parse", "--short", "HEAD")

        def sealed(digit):
            return f"# STATUS: SEALED\n# tree-sha256: {digit * 64}\n"

        git("init", "-q")
        commit("# STATUS: UNSEALED\n")
        first = commit(sealed("a"))
        kept, score.ROOT = score.ROOT, repo
        try:
            check("seal commit: the only seal", score.seal_info()["seal_commit"] == first)
            commit("# STATUS: UNSEALED\n")
            second = commit(sealed("b"))
            got = score.seal_info()
        finally:
            score.ROOT = kept
        check("seal commit: the second seal, not the replaced one",
              got == {"manifest_tree_sha256": "b" * 64, "seal_commit": second}, f"{got}, first {first}, second {second}")


def write_case(hidden: Path, runs: Path, rec_path: Path):
    """--write turns a 1.0 record with one errored scanner into a 1.1 record that
    reproduces, keeping its token totals; it refuses if the transcripts give other totals."""
    run_dir = rec_path.parent
    raw_path = run_dir / "scans/code-hardener.json"
    raw = json.loads(raw_path.read_text())
    for r in raw["scan"]["scannerResults"]:
        if r["scanner"] == "bandit":
            r.update(status="error", error="Traceback")
    raw["findings"] = [f for f in raw["findings"] if f["scanner"] != "bandit"]
    raw_path.write_text(json.dumps(raw))
    usage = {"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": 3,
             "cache_creation_input_tokens": 4}
    (run_dir / "transcripts").mkdir()
    (run_dir / "transcripts/s.jsonl").write_text(json.dumps(
        {"type": "assistant", "message": {"id": "m", "model": "x", "usage": usage}}) + "\n")
    old = {"input": 1, "output": 2, "cache_read": 3, "cache_creation": 4, "total": 10, "replies": 1}

    def run(total, *flags):
        rec = json.loads(rec_path.read_text())
        rec["schema_version"] = "1.0"
        ch = rec["scores"]["code_hardener"]  # under the old rule one crash meant no counts
        rec["scores"]["code_hardener"] = {
            **{k: ch[k] for k in ch if k not in ("complete", "errored_scanners", "scanners")},
            "ran": False, **dict.fromkeys(scoring.SEVERITIES)}
        rec["tokens"] = {**{k: old[k] for k in old if k != "replies"}, "total": total, "source": "s"}
        rec["tokens"]["input"] = total - 9  # consistent in itself
        (run_dir / "build.json").write_text(json.dumps({"tokens": {**old, "input": total - 9, "total": total}}))
        rec_path.write_text(json.dumps(rec))
        res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs), *flags],
                             capture_output=True, text=True)
        return res, json.loads(rec_path.read_text())
    res, rec = run(10)
    check("rescore: a 1.0 record is a difference until upgraded",
          res.returncode == 1 and rec["schema_version"] == "1.0", f"exit {res.returncode}")
    zap = rec["scores"].pop("zap")
    rec_path.write_text(json.dumps(rec))
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs), "--write"],
                         capture_output=True, text=True)
    check("rescore --write: a 1.0 record that lost a score is not repaired in silence",
          res.returncode == 1 and "another score" in res.stdout and "zap" not in json.loads(rec_path.read_text())["scores"])
    rec["scores"]["zap"] = zap
    rec_path.write_text(json.dumps(rec))
    res, rec = run(11, "--write")
    check("rescore --write: refused when the transcripts give another total",
          res.returncode == 1 and "tokens.total differs from the transcripts" in res.stdout
          and rec["schema_version"] == "1.0", f"exit {res.returncode}")
    res, rec = run(10, "--write")
    ch = rec["scores"]["code_hardener"]
    check("rescore --write: upgraded with the breakdown and the errored scanner named",
          res.returncode == 0 and rec["schema_version"] == "1.1" and rec["tokens"]["total"] == 10
          and rec["tokens"]["by_agent"][0]["total"] == 10 and ch["ran"]
          and ch["errored_scanners"] == ["bandit"], f"exit {res.returncode}: {res.stderr[-200:]}")
    rec["tokens"]["by_agent"][0]["agent"] = "INVENTED"
    rec_path.write_text(json.dumps(rec))
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs)],
                         capture_output=True, text=True)
    check("rescore: an invented breakdown differs from the transcripts",
          res.returncode == 1 and "by_agent differs" in res.stdout, f"exit {res.returncode}")
    whole = json.loads(json.dumps(raw))
    for r in raw["scan"]["scannerResults"]:
        if r["scanner"] == "bandit":
            r.update(status="success", error=None, findingsCount=0)
    raw["scan"]["findingsCount"] = {s: sum(f["severity"] == s for f in raw["findings"]) for s in scoring.SEVERITIES}
    raw["scan"]["findingsSummary"] = []
    raw_path.write_text(json.dumps(raw))
    check("rescore: the changed output is a clean scan by itself", scoring.ch_counts(raw_path)["complete"])
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs), "--write"],
                         capture_output=True, text=True)
    check("rescore --write: an errored scanner on record is not erased by changed output",
          res.returncode == 1 and "not rewritten" in res.stdout
          and json.loads(rec_path.read_text())["scores"]["code_hardener"]["errored_scanners"] == ["bandit"])
    raw_path.write_text(json.dumps(whole))
    swapped = json.loads(json.dumps(rec))
    swapped["scores"]["code_hardener"]["errored_scanners"] = ["gitleaks"]
    false = json.loads(json.dumps(rec))
    false["tokens"].update(input=False, source=None)
    check("rescore: a record that breaks the schema or names the wrong scanner is reported",
          rescore.format_problems(swapped) and rescore.format_problems(false))
    rec["schema_version"] = "2.0"
    rec_path.write_text(json.dumps(rec))
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs), "--write"],
                         capture_output=True, text=True)
    check("rescore --write: an unknown record format is refused", res.returncode == 1
          and "unknown record format" in res.stdout and '"2.0"' in rec_path.read_text(), f"exit {res.returncode}")
    rec["schema_version"] = "1.1"
    rec["tokens"] = dict.fromkeys(rec["tokens"], None) | {"source": "s"}
    rec_path.write_text(json.dumps(rec))
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs), "--write"],
                         capture_output=True, text=True)
    check("rescore: null tokens beside a measured build are a difference", res.returncode == 1
          and "the run was measured" in res.stdout, f"exit {res.returncode}")
    del rec["tokens"]["by_agent"], rec["tokens"]["by_phase"]
    check("rescore: null tokens without the breakdown keys are reported", len(rescore.format_problems(rec)) >= 1)
    broken = runs / "prd-a/plain/run-2/record.json"
    broken.parent.mkdir()
    broken.write_text(json.dumps({**rec, "tokens": None}))
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs)],
                         capture_output=True, text=True)
    check("rescore: a record that cannot be read is reported and the rest are checked",
          res.returncode == 1 and "2 record(s), 2 with a difference" in res.stdout and not res.stderr, res.stderr[-200:])
    shutil.rmtree(broken.parent)
    lone = dict(swapped, scores=json.loads(json.dumps(swapped["scores"])))
    for name, s in lone["scores"]["code_hardener"]["scanners"].items():
        s.update(status="errored", reason="x", **dict.fromkeys(scoring.SEVERITIES))
    lone["scores"]["code_hardener"]["errored_scanners"] = sorted(lone["scores"]["code_hardener"]["scanners"])
    check("rescore: a score with no requested scanner that succeeded is reported",
          "schema: $.scores.code_hardener" in str(rescore.format_problems(lone)))
    for what, change in (("the scanners requested were", lambda ch: ch["scanners"].update(
                             extra={**ch["scanners"]["gitleaks"], **dict.fromkeys(scoring.SEVERITIES, 0), "requested": True})),
                         ("was skipped: timeout", lambda ch: ch["scanners"]["checkov"].update(
                             status="skipped", reason="timeout", **dict.fromkeys(scoring.SEVERITIES))),
                         ("part of the build was not read: extra", lambda ch: (
                             ch.update(complete=True, errored_scanners=[]), ch["scanners"].update(extra={
                                 "requested": False, "status": "skipped", "reason": "file_inventory_truncated",
                                 "coverage": None, **dict.fromkeys(scoring.SEVERITIES)}),
                             ch["scanners"]["bandit"].update(status="success", reason=None, **dict.fromkeys(scoring.SEVERITIES, 0)))),
                         ("the scanners add up to", lambda ch: ch.update(high=8))):
        odd = json.loads(json.dumps(swapped))
        odd["scores"]["code_hardener"]["errored_scanners"] = ["bandit"]
        change(odd["scores"]["code_hardener"])
        said = str(rescore.format_problems(odd))
        check(f"rescore: a record is reported if {what}", what in said, said[:300])
    check("rescore: a missing count is a difference from null",
          rescore.diff({"high": None}, {}) != [] and rescore.diff({"high": None}, {"high": None}) == [])
    err = run_dir / "scans/hidden-tests.attempt-1.host-check-after.txt"
    log = run_dir / "scans/hidden-tests.attempt-1.stderr.txt"
    held = log.read_text(), (run_dir / "scans/hidden-tests.attempt-1.stdout.jsonl").read_text()
    log.write_text("")
    (run_dir / "scans/hidden-tests.attempt-1.stdout.jsonl").write_text("")
    res, rec = run(10, "--write")
    check("rescore --write: refused when a score would be lost", res.returncode == 1
          and "another score" in res.stdout and rec["schema_version"] == "1.0" and err.exists(),
          f"exit {res.returncode}")
    log.write_text(held[0])
    (run_dir / "scans/hidden-tests.attempt-1.stdout.jsonl").write_text(held[1])
    zap = run_dir / "scans/zap.json"
    kept = zap.read_bytes()
    zap.unlink()
    res, rec = run(10, "--write")
    check("rescore --write: refused when raw output is missing", res.returncode == 1
          and "is missing" in res.stdout and rec["schema_version"] == "1.0", f"exit {res.returncode}")
    cut = json.loads(kept)
    cut["site"] = []
    zap.write_text(json.dumps(cut))
    res, rec = run(10, "--write")
    check("rescore --write: refused when saved output was cut short", res.returncode == 1
          and "another score" in res.stdout and rec["schema_version"] == "1.0", f"exit {res.returncode}")
    zap.write_bytes(kept)
    healed = json.loads(json.dumps(whole))
    for r in healed["scan"]["scannerResults"]:
        if r["scanner"] == "bandit":
            r.update(status="success", error=None, findingsCount=0)
    healed["scan"]["findingsCount"] = dict.fromkeys(scoring.SEVERITIES, 0)
    raw_path.write_text(json.dumps(healed))
    res, rec = run(10, "--write")
    check("rescore --write: a scan that did not run is not promoted by a clean one put in its place",
          res.returncode == 1 and "another score" in res.stdout and rec["schema_version"] == "1.0",
          f"exit {res.returncode}")
    extra = json.loads(json.dumps(healed))
    extra["scan"]["scannerResults"].append({"scanner": "spectral", "status": "error", "error": "x"})
    raw_path.write_text(json.dumps(extra))
    res, rec = run(10, "--write")
    check("rescore --write: an error of a scanner nobody asked for does not promote a scan either",
          res.returncode == 1 and "another score" in res.stdout and rec["schema_version"] == "1.0")
    raw_path.write_text(json.dumps(whole))
    leak = run_dir / "scans/x.log"
    leak.write_text("sk-ant-" + "x")
    before = rec_path.read_bytes()
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs), "--write"],
                         capture_output=True, text=True)
    check("rescore --write: a login beside the record leaves the record as it was",
          res.returncode == 1 and "token shape" in res.stdout and rec_path.read_bytes() == before)
    leak.unlink()
    raw_path.write_text(json.dumps({**whole, "tool_version": "another, " + whole["tool_version"]}))
    res, rec = run(10, "--write")
    check("rescore --write: refused when another scanner version made the output", res.returncode == 1
          and "tool_version" in res.stdout and rec["schema_version"] == "1.0", f"exit {res.returncode}")
    raw_path.write_text(json.dumps(whole))
    saved = run_dir / "scans/tokens.json"
    saved.write_text(json.dumps({**old, "total": 11}))
    res, rec = run(10, "--write")
    check("rescore --write: refused when the count saved at scoring disagrees", res.returncode == 1
          and "differs from scans/tokens.json" in res.stdout and rec["schema_version"] == "1.0", f"exit {res.returncode}")
    saved.unlink()
    logs = run_dir / "transcripts"
    logs.rename(run_dir / "away")
    rec = json.loads(rec_path.read_text())
    (run_dir / "build.json").rename(run_dir / "away.json")
    rec["tokens"].update(by_agent=[], by_phase=[])
    try:
        rescore.rewrite(rec, rec["scores"] | {"code_hardener": scoring.ch_counts(raw_path)}, run_dir)
        refused = False
    except RuntimeError as exc:
        refused = "needs a saved count" in str(exc)
    check("rescore --write: a 1.0 record cannot vouch for its own breakdown", refused)
    split = {k: {**old, "by_agent": [k], "by_phase": []} for k in ("real", "other")}
    (run_dir / "build.json").write_text(json.dumps({"tokens": old}))
    saved.write_text(json.dumps(split["real"]))
    row = {**{k: old[k] for k in old if k != "replies"}, "replies": 1}
    agent = {**row, "agent": "s", "type": "main", "description": None, "phase": None, "phase_source": "time",
             "models": ["m"], "max_context": 8}
    fewer = {"tokens": {**{k: old[k] for k in old if k != "replies"}, "source": "s", "by_agent": [agent],
                        "by_phase": [{**row, "phase": "unmarked"}]}}
    saved.unlink()
    (run_dir / "build.json").write_text(json.dumps({"tokens": {**old, "replies": 2}}))
    check("rescore: a breakdown with fewer replies than were counted is reported",
          "2" in str(rescore.token_problems(fewer, run_dir)[0]))
    (run_dir / "build.json").write_text(json.dumps({"tokens": old}))
    check("rescore: the same breakdown with the right number is not", not rescore.token_problems(fewer, run_dir)[0])
    saved.write_text(json.dumps(split["real"]))
    check("rescore: the breakdown is checked against the first saved count that has one",
          "tokens.by_agent differs from scans/tokens.json" in rescore.token_problems(
              {"tokens": {**split["other"], "source": "s"}}, run_dir)[0])
    saved.unlink()
    logs.symlink_to(run_dir / "away")
    nulls = {"tokens": {**dict.fromkeys(("input", "output", "cache_read", "cache_creation", "total",
                                         "by_agent", "by_phase")), "source": "s"}}
    measured = rescore.token_problems(nulls, run_dir)[0]
    (run_dir / "build.json").rename(run_dir / "hold.json")
    check("rescore: null tokens are wrong if any saved count has a total, even if the transcripts cannot be read",
          measured and not rescore.token_problems(nulls, run_dir)[0])
    (run_dir / "hold.json").rename(run_dir / "build.json")
    logs.unlink()
    (run_dir / "away").rename(logs)
    (run_dir / "away.json").rename(run_dir / "build.json")
    run(10, "--write")
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs)],
                         capture_output=True, text=True)
    check("rescore: the upgraded record reproduces and says it is partial",
          res.returncode == 0 and "errored and not counted: bandit" in res.stdout, f"exit {res.returncode}")


def rescore_case(hidden: Path):
    runs = ROOT / "tests/fixtures/rescore-runs"
    res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(runs)],
                         capture_output=True, text=True)
    check("rescore: committed fixture record reproduces", res.returncode == 0,
          res.stdout.strip().splitlines()[-1] if res.stdout.strip() else res.stderr[-200:])
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "runs"
        shutil.copytree(runs, copy)
        rec_path = copy / "prd-a/plain/run-1/record.json"
        rec = json.loads(rec_path.read_text())
        untouched = rec_path.read_text()
        rec["scores"]["zap"]["high"] += 1
        rec_path.write_text(json.dumps(rec))
        res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(copy)],
                             capture_output=True, text=True)
        check("rescore: a changed score is a difference", res.returncode == 1 and "DIFF" in res.stdout,
              f"exit {res.returncode}")
        rec_path.write_text(untouched)
        write_case(hidden, copy, rec_path)
        bad = Path(tmp) / "hidden"
        shutil.copytree(hidden, bad)
        target = bad / "test_prd_a.py"
        data = bytearray(target.read_bytes())
        data[100] ^= 1
        target.write_bytes(bytes(data))
        res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(bad), str(runs)],
                             capture_output=True, text=True)
        check("rescore: one changed hidden-test byte refuses before scoring",
              res.returncode == 3 and "nothing was scored" in res.stdout and "OK   " not in res.stdout,
              f"exit {res.returncode}: {res.stdout.strip().splitlines()[-1] if res.stdout.strip() else ''}")


def main() -> int:
    if len(sys.argv) > 2 or sys.argv[1:] and not (Path(sys.argv[1]) / "criteria-map.json").exists():
        print("usage: python3 tests/test-harness.py [<hidden-tests-dir>]", file=sys.stderr)
        return 2
    hidden = Path(sys.argv[1]).resolve() if sys.argv[1:] else None
    seal_commit_case()
    tokens_case()
    breakdown_case()
    marker_case()
    hostile_case()
    scanners_case()
    ch_case()
    collect_case()
    build_case()
    arms_case()
    if hidden:
        coverage_case(hidden)
        unscored_case(hidden)
        sealed_case(hidden)
        rescore_case(hidden)
    print(f"{len(failures)} failure(s)" + ("" if hidden else
          "; NOT RUN without the hidden tests: coverage, unscored, sealed, rescore"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
