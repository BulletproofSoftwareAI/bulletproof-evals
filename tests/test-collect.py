#!/usr/bin/env python3
"""What is saved of a scan and of a session, and the token count over it, on invented data.

Usage: python3 tests/test-collect.py
Exit 0 only if every check passes.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import build  # noqa: E402
import runfiles  # noqa: E402
import scanners  # noqa: E402
import scoring  # noqa: E402
import tokens  # noqa: E402

failures = []
SKIPS = [{"scanner": "one", "skipReason": "no_matching_files"}, {"scanner": "extra", "skipReason": "timeout"}, {}, None]


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{f': {detail}' if detail and not ok else ''}")
    if not ok:
        failures.append(label)


def scans():
    def run(out, broken=None, skips=SKIPS):
        def api(method, path, body=None, timeout=60):
            if broken and broken in path:
                raise RuntimeError(f"{path} -> 500")
            if path.endswith("/dispositions"):
                return {"data": {"skippedScanners": skips}}
            if "/findings" in path:
                return {"data": [{"id": path[-1]}], "meta": {"totalPages": 2}}
            return {"data": {"id": "s1", "status": "completed"}}
        kept = scanners._ch, scanners.stage_source, scanners.ch_version
        scanners._ch, scanners.stage_source, scanners.ch_version = api, lambda *a: None, lambda: "v"
        try:
            scanners.ch_scan(Path("src"), "n", out)
        except Exception as exc:  # noqa: BLE001 - reported as the failure of the check
            return {"error": f"{type(exc).__name__}: {exc}"}
        finally:
            scanners._ch, scanners.stage_source, scanners.ch_version = kept
        return json.loads(out.read_text())
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "code-hardener.json"
        got = run(out)
        check("collect: the skip list is saved as it came", got.get("skipped_scanners") == SKIPS, str(got)[:200])
        check("collect: every page of findings", [f["id"] for f in got.get("findings", [])] == ["1", "2"], str(got)[:200])
        for part in ("/dispositions", "/findings"):
            before = sorted(p.name for p in Path(tmp).iterdir())
            got = run(out, broken=part)
            check(f"collect: an answer {part} refuses is saved as its error, the rest is kept",
                  "500" in json.dumps(got) and (got.get("scan") or {}).get("status") == "completed", str(got)[:200])
            check(f"collect: the answer before it is kept ({part})", len(list(Path(tmp).iterdir())) == len(before) + 1, str(before))


def control():
    """The control of Code Hardener with invented answers: it passes on a planted finding and none without it, and fails otherwise."""
    spec = importlib.util.spec_from_file_location("ch_control", Path(scanners.__file__).parent / "controls/code-hardener.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def run(found, status="completed"):
        """found: how many credential findings the planted and the clean copy have."""
        def scan(_src, name, _out):
            many = found["planted" in name]
            rows = [{"id": str(n), "scanId": "s", "scanner": "gitleaks", "severity": "high", "status": "open", "title": "Secret"} for n in range(many)]
            return {"scan_id": "s", "requested_scanners": ["gitleaks"], "skipped_scanners": [], "findings": rows, "scan": {
                "id": "s", "status": status, "dispositionsSummary": {"totalDismissed": 0}, "findingsCount": {v: many * (v == "high") for v in runfiles.SEVERITIES},
                "scannerResults": [{"scanner": "gitleaks", "status": "success", "coverageState": "measured", "filesScanned": 2, "findingsCount": many}]}}
        kept = scanners.ch_scan, scanners.ch_version, sys.argv
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            out = Path(tmp) / "evidence.txt"
            scanners.ch_scan, scanners.ch_version, sys.argv = scan, lambda: "v", ["code-hardener.py", "--out", str(out)]
            try:
                return module.main(), out.read_text()
            except Exception as exc:  # noqa: BLE001 - reported as the failure of the check
                return None, f"{type(exc).__name__}: {exc}"
            finally:
                scanners.ch_scan, scanners.ch_version, sys.argv = kept
    code, said = run({True: 1, False: 0})
    check("control: a finding where one is planted and none elsewhere passes", code == 0 and said.count("PASS") == 2 and '"high": 1' in said, said)
    code, said = run({True: 0, False: 1})
    check("control: the other way round fails", code == 1 and said.count("FAIL") == 2, said)
    code, said = run({True: 1, False: 0}, status="failed")
    check("control: scans that did not complete fail", code == 1 and said.count("FAIL") == 2, said)


def scan_names():
    """The copy for Code Hardener replaces a folder of its name: only a plain name directly under the scan folder is taken."""
    kept = scanners.CH_SCAN_ROOT, scanners.run
    with tempfile.TemporaryDirectory() as tmp:
        root, beside, src = Path(tmp) / "scan", Path(tmp) / "beside", Path(tmp) / "src"
        src.mkdir()
        scanners.CH_SCAN_ROOT, scanners.run = root, lambda *a, **k: None
        try:
            for name in ("../beside", str(beside), "..", ".", "", "a/b", "a/../../beside", "a\n"):
                for folder in (root / "a/b", beside):
                    folder.mkdir(parents=True, exist_ok=True)
                    (folder / "file").write_text("x")
                try:
                    scanners.stage_source(src, name)
                    said = "taken"
                except (ValueError, OSError) as exc:
                    said = str(exc)
                check(f"collect: the scan name {name.replace(tmp, '')!r} is refused before anything is deleted", "plain name" in said
                      and (beside / "file").exists() and (root / "a/b/file").exists(), said)
            (root / "prd-a-plain-run-1").mkdir()
            (root / "prd-a-plain-run-1/old").write_text("x")
            made = scanners.stage_source(src, "prd-a-plain-run-1")
            check("collect: the copy of an earlier scan of the same name is replaced", made == root / "prd-a-plain-run-1" and not (made / "old").exists())
        finally:
            scanners.CH_SCAN_ROOT, scanners.run = kept


def live_scans():
    """ZAP and Nuclei with a stand-in for Docker that writes the report into the mounted folder."""
    def docker(*args, **_k):
        for place in (a.split(":")[0] for a in args if str(a).endswith(":rw")):
            (Path(place) / ("zap.json" if "zap" in place else "nuclei.jsonl")).write_text("{}\n")
        return subprocess.CompletedProcess(args, 0, "2000-01-01T00:00:05Z 2000-01-01T00:01:05.25Z\n" if args[0] == "inspect" else "said", "said")
    kept = scanners.docker, scanners.require_w310, scanners.remove_container
    scanners.docker, scanners.require_w310, scanners.remove_container = docker, lambda *a: None, lambda *a: None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for _ in range(2):
                told = [scanners.zap_scan("n", "t", Path(tmp) / "zap.json"),
                        scanners.nuclei_scan("n", "t", Path(tmp), Path(tmp) / "nuclei.jsonl")]
            names = sorted(p.name for p in Path(tmp).iterdir())
    finally:
        scanners.docker, scanners.require_w310, scanners.remove_container = kept
    check("collect: both say when their program began and ended", [t["ran"] for t in told] == [[946684805.0, 946684865.25]] * 2, str(told))
    check("collect: the report and log of a first try are kept", names == sorted(
        f"{stem}{k}.{end}" for stem, ends in (("zap", ("json", "log")), ("nuclei", ("jsonl", "log"))) for end in ends for k in ("", ".try-1")), str(names))


def entry(mid, output, **more):
    return json.dumps({"type": "assistant", "message": {"id": mid, "model": "m", "usage": {"input_tokens": 1, "output_tokens": output}}, **more}) + "\n"


def token_count():
    with tempfile.TemporaryDirectory() as tmp:
        sub = Path(tmp) / "s1/subagents"
        sub.mkdir(parents=True)
        (Path(tmp) / "s1.jsonl").write_text(entry("a", 5) + entry("a", 7))
        for n, meta in (("1", {"agentType": "team:critic", "description": "private words"}), ("2", {"agentType": "team:critic"}),
                        ("3", None), ("4", {"agentType": "private words, not a name"})):
            (sub / f"agent-{n}.jsonl").write_text(entry(f"b{n}", 2))
            if meta:
                (sub / f"agent-{n}.meta.json").write_text(json.dumps(meta))
        got = tokens.count(Path(tmp))
        agents = got.get("by_agent", {})
        check("tokens: per kind of agent", {k: (v["sessions"], v["output"]) for k, v in agents.items()}
              == {"main": (1, 7), "team:critic": (2, 4), "unknown": (2, 4)}, str(agents))
        check("tokens: the agents add up to the total", sum(v["total"] for v in agents.values()) == got["total"], str(agents))
        check("tokens: no free text of a session", "private" not in json.dumps(got))
        check("tokens: a build without phases is all unmarked", {k: (v["replies"], v["total"]) for k, v in got.get("by_phase", {}).items()}
              == {"unmarked": (got["replies"], got["total"])}, str(got.get("by_phase")))
        (sub / "agent-4.meta.json").write_text(json.dumps({"agentType": "sk-" + "ant-oat01-" + "x" * 30}))
        check("tokens: a login as the name of an agent is not taken over", "x" * 30 not in json.dumps(tokens.count(Path(tmp))))
        (sub / "agent-4.meta.json").write_text("[]")
        usage = lambda u, mid="c": json.dumps({"type": "assistant", "message": {"id": mid, "usage": u}}) + "\n"  # noqa: E731
        for name, line, fine in (("a message that is text", '{"type": "user", "message": "hi"}\n', True), ("text as a count", usage({"output_tokens": "many"}), False),
                                 ("a negative count", usage({"output_tokens": -5}), False), ("a list as message id", usage({"output_tokens": 1}, [1]), False),
                                 ("usage without an id", usage({"output_tokens": 1}, None), False), ("null as a count", usage({"output_tokens": None}), True),
                                 *((f"{wrong!r} as a count", usage({"output_tokens": wrong}), False) for wrong in ("", False, [], {}, 0.0))):
            (sub / "agent-1.jsonl").write_text(entry("b1", 2) + line)
            try:
                how = "passed over" if tokens.count(Path(tmp))["output"] == got["output"] else "another total"
            except runfiles.BadRun:
                how = "refused"
            except Exception as exc:  # noqa: BLE001 - the fault this case is about
                how = type(exc).__name__
            want = "passed over" if fine else "refused"
            check(f"tokens: {name} is {want}", how == want, how)
        (sub / "agent-1.jsonl").write_text(entry("b1", 2))
        stream = {"modelUsage": None}
        for name, copied, line, counts in (("whole", True, "", True), ("a failed copy", False, "", False), ("a cut file", True, '{"cut', False)):
            (sub / "agent-1.jsonl").write_text(entry("b1", 2) + line)
            try:
                counted, _cross, problems = build.token_result(Path(tmp), copied, stream)
            except Exception as exc:  # noqa: BLE001 - it must never cost the build its record
                counted, problems = type(exc).__name__, []
            check(f"tokens: {name}: {'a count' if counts else 'no count, a problem without a path, and no crash'}",
                  isinstance(counted, dict) if counts else counted is None and problems and tmp not in str(problems), f"{counted} {problems}")
        (sub / "agent-1.jsonl").write_text(entry("b1", 2) + '{"cut')
        try:
            said = str(tokens.count(Path(tmp))["total"])
        except runfiles.BadRun as exc:
            said = str(exc)
        check("tokens: a cut transcript is refused by name and line, not counted short", "agent-1.jsonl" in said and "line 2" in said, said)


def token_phases():
    """The phases come from the descriptions of subagents, in time order."""
    at = lambda minute: {"timestamp": f"2000-01-01T00:{minute:02}:00.000Z"}  # noqa: E731
    with tempfile.TemporaryDirectory() as tmp:
        run = Path(tmp) / "subagents"  # a folder above the transcripts says nothing about them
        sub = run / "transcripts/s1/subagents"
        sub.mkdir(parents=True)
        (run / "transcripts/s1.jsonl").write_text(entry("m0", 1, **at(1)) + entry("m1", 10, **at(12)) + entry("m2", 100, **at(22)) + entry("m3", 1000))
        for n, minute, what in ((1, 10, "Phase 1 threat model, private words"), (2, 20, "phase 2.5: design"), (3, 21, "no number"),
                                (4, 30, "Phase 1 second look"), (5, 5, "Phase 1234")):
            (sub / f"agent-{n}.jsonl").write_text(entry(f"b{n}", 2, **at(minute)) + entry(f"c{n}", 3, **at(50)))
            (sub / f"agent-{n}.meta.json").write_text(json.dumps({"agentType": "team:critic", "description": what}))
        got = tokens.count(run / "transcripts")
        phases = got.get("by_phase", {})
        check("tokens: per phase", {k: v["output"] for k, v in phases.items()} == {"unmarked": 1006, "1": 20, "2.5": 110}, str(phases))
        check("tokens: the phases add up to the total", all(sum(v[k] for v in phases.values()) == got[k] for k in ("total", "output", "replies")), str(phases))
        check("tokens: no free text in the phases", "private" not in json.dumps(got))
        older = {k: v for k, v in got.items() if k not in ("by_agent", "by_phase")}
        block = scoring.token_block({"tokens": older}, run / "transcripts")
        check("tokens: an older build gets both splits from its transcripts",
              (block.get("by_agent"), block.get("by_phase")) == (got["by_agent"], phases) and block["total"] == got["total"], str(block))
        block = scoring.token_block({"tokens": {**older, "total": older["total"] + 1}}, run / "transcripts")
        check("tokens: no split when the transcripts give another total", "by_phase" not in block and block["total"] == older["total"] + 1, str(block))
        (sub / "agent-3.meta.json").write_text(json.dumps({"agentType": "main", "description": "no number"}))
        named = tokens.count(run / "transcripts")["by_phase"]
        check("tokens: a subagent called main counts for the phase in which it started", named == phases, str(named))
        kept = {**older, "by_agent": got["by_agent"]}
        (sub / "agent-3.meta.json").write_text(json.dumps({"agentType": "team:critic", "description": "no number"}))
        block = scoring.token_block({"tokens": kept}, run / "transcripts")
        check("tokens: a build with a split by agent gets the one by phase", block.get("by_phase") == phases and block["by_agent"] == got["by_agent"], str(block))
        (sub / "agent-3.meta.json").unlink()
        block = scoring.token_block({"tokens": kept}, run / "transcripts")
        check("tokens: a lost description does not replace the recorded split by agent",
              block["by_agent"] == got["by_agent"] and "by_phase" not in block, str(block))
        (sub / "agent-1.jsonl").write_text('{"cut')
        check("tokens: no split, and no crash, from a cut transcript", "by_phase" not in scoring.token_block({"tokens": older}, run / "transcripts"))


for case in (scans, control, scan_names, live_scans, token_count, token_phases):
    case()
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
