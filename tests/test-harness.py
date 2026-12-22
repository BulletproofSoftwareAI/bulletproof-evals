#!/usr/bin/env python3
"""Offline tests of the W3-10 harness's scoring and counting (PLAN tasks 7, 11, 12).

Usage: python3 tests/test-harness.py <hidden-tests-dir>

  coverage  a known pass/fail pattern on PRD-A gives exactly the expected criteria count,
            and matches what the sealed runner's own summary rule gives
  tokens    duplicate reply entries count once; subagent transcripts are included
  scanners  ZAP riskcodes and Nuclei severities are counted as documented
  unscored  no scored attempt counts every test failed and 0 criteria met
  ch        a Code Hardener scanner that did not succeed has no numbers, the others count
  control   the Code Hardener control fails if a scanner crashed
  early     a build with no tokens per agent is refused before anything is scanned
  build     the login and token-shaped strings are scrubbed; service-limit events found
  arms      the two arm files differ only in arm-specific fields
  sealed    importing the sealed launcher writes no bytecode into the hidden directory
  rescore   scripts/rescore.sh reproduces the committed fixture record (exit 0); a changed
            score is reported as a difference (exit 1); one changed byte in a hidden-test
            file stops it before anything is scored (exit 3)
Exit 0 only if every case passes.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))
import build  # noqa: E402
import compare  # noqa: E402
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


def ch_case():
    req = ["gitleaks", "bandit", "checkov"]
    low = {"scanner": "bandit", "severity": "low", "status": "open"}
    waved = {"scanner": "gitleaks", "severity": "high", "status": "ignored", "dismissedReason": "[Auto] a rule"}

    def score(change=None, findings=(low, waved), skipped="no_matching_files", status="completed", more=(),
              waived=("checkov",), dismissed=None, spoil=None):
        """The score of a scan whose bandit row is changed, with more result rows added."""
        rows = [{"scanner": "gitleaks", "status": "success", "findingsCount": 0},
                {"scanner": "bandit", "status": "success", "findingsCount": 1, **(change or {})},
                {"scanner": "checkov", "status": "skipped", "findingsCount": 0},
                {"scanner": "never-asked", "status": "skipped", "findingsCount": 0}, *more]
        if findings is not None:
            findings = [{"id": f"id-{n}", "scanId": "s1", **f} for n, f in enumerate(findings)]
            if dismissed is None:
                dismissed = sum(f["status"] == "ignored" for f in findings)
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "code-hardener.json"
            data = {
                "tool_version": "v", "scan_id": "s1", "requested_scanners": req, "findings": findings,
                "skipped_scanners": [{"scanner": s, "skipReason": skipped} for s in waived],
                "scan": {"status": status, "scannerResults": [r for r in rows if r],
                         "dispositionsSummary": {"totalDismissed": dismissed}}}
            if spoil:
                spoil(data)
            raw.write_text(json.dumps(data))
            return scoring.ch_counts(raw)

    whole = score()
    check("ch: a clean scan is complete, and names no scanner that was not asked for and did nothing",
          whole["ran"] and whole["complete"] and (whole["high"], whole["low"]) == (1, 1)
          and sorted(whole["scanners"]) == sorted(req))
    check("ch: a dismissed finding counts, and what dismissed it is shown",
          whole["scanners"]["gitleaks"]["dismissed"] == 1
          and whole["scanners"]["gitleaks"]["dismissed_by"] == {"[Auto] a rule": 1})
    for what, got in (
            ("crashed", score({"status": "error", "error": "Traceback"}, findings=(waved,))),
            ("crashed after it delivered some", score({"status": "error", "error": "Traceback"})),
            ("succeeded with an error text", score({"error": "Traceback"})),
            ("delivered fewer findings than it reports", score(findings=(waved,))),
            ("delivered more findings than it reports", score({"findingsCount": 0})),
            ("reports no number of findings", score({"findingsCount": None})),
            ("reports true for its number of findings", score({"findingsCount": True})),
            ("has a finding of an unknown status", score({"findingsCount": 0}, findings=(waved, {**low, "status": "odd"}))),
            ("has a finding of an unknown severity", score(findings=(waved, {**low, "severity": "blocker"}))),
            ("has a finding of no status", score(findings=(waved, {**low, "status": None}))),
            ("was skipped with an error", score({"status": "skipped", "error": "x", "findingsCount": 0},
                                                findings=(waved,), waived=("checkov", "bandit"))),
            ("was skipped and reports findings", score({"status": "skipped", "findingsCount": 3},
                                                       findings=(waved,), waived=("checkov", "bandit"))),
            ("has no result", score({"scanner": "never-asked", "status": "skipped", "findingsCount": 0}, findings=(waved,))),
            ("has two results", score(more=[{"scanner": "bandit", "status": "success", "findingsCount": 1}]))):
        entry = got["scanners"]["bandit"]
        check(f"ch: a scanner that {what} is errored without numbers, and the others count",
              got["errored_scanners"] == ["bandit"] and got["ran"] and not got["complete"] and got["high"] == 1
              and got["low"] == 0 and entry["reason"] and all(entry[s] is None for s in scoring.SEVERITIES),
              json.dumps(got)[:300])
    check("ch: a skip for another reason is an error", score(skipped="timeout")["errored_scanners"] == ["checkov"])
    for what, spoil in (
            ("a finding with no id", lambda d: d["findings"][0].pop("id")),
            ("a finding of another scan", lambda d: d["findings"][0].update(scanId="s0")),
            ("a finding with a number as its severity", lambda d: d["findings"][0].update(severity=3)),
            ("an empty result row", lambda d: d["scan"]["scannerResults"].append(None)),
            ("a findings page that had no list", lambda d: d.update(findings="page 1 of the findings has no list")),
            ("an empty skip", lambda d: d["skipped_scanners"].append(None))):
        try:
            got = score(spoil=spoil)
        except Exception as exc:
            got = {"ran": f"crashed: {type(exc).__name__}", "high": 0, "errored_scanners": []}
        check(f"ch: a scan with {what} gives no counts and says why", got["ran"] is False and got["high"] is None
              and got["errored_scanners"] == sorted(req) and got["scanners"]["bandit"]["reason"], json.dumps(got)[:300])
    check("ch: if the reasons for skips could not be had, only the skipped scanner is an error", score(
        spoil=lambda d: d.update(skipped_scanners="dispositions unavailable: x"))["errored_scanners"] == ["checkov"])
    hidden_row = score(more=[{"scanner": "spectral", "status": "skipped", "error": "x", "findingsCount": 1}])
    check("ch: an added scanner skipped with an error is named", hidden_row["errored_scanners"] == ["spectral"])
    extra = score(findings=(low, waved, {**low, "scanner": "spectral", "severity": "high"}),
                  more=[{"scanner": "spectral", "status": "success", "findingsCount": 1}])
    check("ch: an added scanner is not in the totals, and the note gives its counts",
          extra["high"] == 1 and extra["complete"] and "spectral 0/1/0/0/0" in (extra["note"] or ""), str(extra["note"]))
    added = score(more=[{"scanner": "spectral", "status": "error", "error": "x"}])
    check("ch: a scanner the platform added is held to the same rule",
          added["errored_scanners"] == ["spectral"] and not added["scanners"]["spectral"]["requested"])
    for what, got in (
            ("did not complete", score(status="failed")),
            ("has no list of findings", score({"findingsCount": 0}, findings=None, dismissed=0)),
            ("lost a dismissed finding", score(findings=(low,), dismissed=1)),
            ("delivered a finding twice", score({"findingsCount": 2}, findings=(
                waved, {**low, "id": "same"}, {**low, "id": "same"})))):
        check(f"ch: a scan that {what} gives no counts", not got["ran"] and got["high"] is None
              and got["errored_scanners"] == sorted(req), json.dumps(got)[:300])
    only = score({"status": "error"}, findings=(waved, {**low, "scanner": "spectral"}), skipped="timeout",
                 more=[{"scanner": "spectral", "status": "success", "findingsCount": 1},
                       {"scanner": "gitleaks", "status": "error"}])
    check("ch: no requested scanner ran, and the record says the added one is shown but not scored",
          not only["ran"] and only["low"] is None and only["scanners"]["spectral"]["low"] == 1
          and "nothing is scored" in (only.get("note") or "") and "spectral 0/0/0/1/0" in only["note"], json.dumps(only.get("note")))
    crashed = score({"status": "error", "error": "Traceback"})
    records = [{"run_id": r, "scores": {"code_hardener": c}} for r, c in (("a", whole), ("b", crashed))]
    both, left_out = compare.compare(*records)
    check("compare: only scanners that succeeded in both runs, the rest named",
          list(both) == ["gitleaks"] and left_out == {"bandit": ("success", "errored"), "checkov": ("skipped", "skipped")})
    with tempfile.TemporaryDirectory() as tmp:
        for name, block in (("a", whole), ("b", score(status="failed"))):
            (Path(tmp) / name).write_text(json.dumps({"run_id": name, "scores": {"code_hardener": block}}))
        res = subprocess.run([sys.executable, str(ROOT / "harness/compare.py"), f"{tmp}/a", f"{tmp}/b"],
                             capture_output=True, text=True)
    check("compare: nothing in common gives no total, and still names the scanners", res.returncode == 1
          and "NOTHING TO COMPARE" in res.stdout and "0/0" not in res.stdout and "left out: gitleaks" in res.stdout,
          res.stdout[-200:] + res.stderr[-200:])


    unscored = {"ran": False, "scanners": {"spectral": {**whole["scanners"]["bandit"], "requested": False}}}
    records = [{"run_id": r, "scores": {"code_hardener": unscored}} for r in "ab"]
    check("compare: an added scanner is not compared, even if both runs have it", not compare.compare(*records)[0])


def pages_case():
    """A findings page without a list is saved as such, not as an empty list."""
    kept = {n: getattr(scanners, n) for n in ("stage_source", "_ch", "ch_version")}

    def answer(method, path, *_):
        if "/findings" in path:
            return {"data": None}
        return {"data": {"id": "s", "status": "completed", "skippedScanners": []}}
    try:
        scanners.stage_source, scanners.ch_version, scanners._ch = lambda *_: None, lambda: "v", answer
        with tempfile.TemporaryDirectory() as tmp:
            raw = scanners.ch_scan(Path(tmp), "x", Path(tmp) / "code-hardener.json")
    finally:
        for name, was in kept.items():
            setattr(scanners, name, was)
    check("scanners: a findings page with no list is not saved as an empty list", raw["findings"] != [], str(raw["findings"]))


def diff_case():
    for what, a, b in (("a missing field and a null", {"n": None}, {}), ("false and 0", {"n": False}, {"n": 0})):
        check(f"rescore: {what} are different", len(rescore.diff(a, b)) == 1 and not rescore.diff(a, a))


def control_case():
    """The Code Hardener control, on made-up scans in which gitleaks ran or crashed."""
    spec = importlib.util.spec_from_file_location("ch_control", ROOT / "harness/controls/code-hardener.py")
    control = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(control)

    def scan(crash, src, name, out):
        planted = "planted" in name
        ok = {"scanner": "gitleaks", "status": "success", "findingsCount": int(planted)}
        raw = {"scan_id": "s", "skipped_scanners": [], "tool_version": "v", "requested_scanners": ["gitleaks", "bandit"], "findings": [
            {"id": "1", "scanId": "s", "scanner": "gitleaks", "severity": "high", "status": "open"}] if planted else [],
            "scan": {"status": "completed", "dispositionsSummary": {"totalDismissed": 0}, "scannerResults": [
                {"scanner": "gitleaks", "status": "error", "findingsCount": 0} if crash and not planted else ok,
                {"scanner": "bandit", "status": "success", "findingsCount": 0}]}}
        out.write_text(json.dumps(raw))
        return raw
    kept = control.scanners.ch_scan, control.scanners.ch_version, control.credential_findings, sys.argv
    codes = {}
    try:
        control.scanners.ch_version, control.credential_findings = lambda: "v", lambda raw: raw["findings"]
        for crash in (False, True):
            control.scanners.ch_scan = lambda *a, crash=crash: scan(crash, *a)
            with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
                sys.argv = ["x", "--out", f"{tmp}/evidence.txt"]
                codes[crash] = control.main()
    finally:
        control.scanners.ch_scan, control.scanners.ch_version, control.credential_findings, sys.argv = kept
    check("control: passes when every scanner ran, fails when one crashed on the clean app",
          codes == {False: 0, True: 1}, str(codes))


def early_case():
    said = {}
    kept = (score.image_id, score.verify_seal, sys.argv)
    try:
        score.image_id = lambda _image: score.load_arm("plain")["image_id"]
        score.verify_seal = lambda _hidden: sys.exit("went on to score")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "build.json").write_text(json.dumps({"tokens": {"total": 1}}))
            sys.argv = ["x", "record", "--prd", "prd-a", "--arm", "plain", "--run", "1", "--run-dir", tmp,
                        "--claims-done", "yes", "--hidden", tmp, "--templates", tmp]
            for lines in ("", json.dumps({"type": "assistant", "message": {"id": "m", "usage": {
                    "input_tokens": 1, "output_tokens": 1}}})):
                (Path(tmp) / "transcripts").mkdir(exist_ok=True)
                (Path(tmp) / "transcripts/s.jsonl").write_text(lines)
                try:
                    score.main()
                except SystemExit as exc:
                    said[bool(lines)] = str(exc)
    finally:
        score.image_id, score.verify_seal, sys.argv = kept
    check("early: a build whose tokens cannot be counted is refused before scoring", "REFUSED" in said[False], said[False])
    check("early: a build with no count is counted again from its transcripts", said[True] == "went on to score", said[True])


def stopped(path: Path) -> str:
    try:
        return f"counted {tokens.count(path)['total']}"
    except Exception as exc:
        return type(exc).__name__


def agents_case():
    """Every reply is one agent's, and the agents add up to the total."""
    def reply(mid, out):
        return json.dumps({"type": "assistant", "message": {"id": mid, "model": "m", "usage": {
            "input_tokens": 1, "output_tokens": out, "cache_read_input_tokens": 2, "cache_creation_input_tokens": 3}}}) + "\n"
    with tempfile.TemporaryDirectory() as tmp:
        side = Path(tmp) / "p/s/subagents"
        side.mkdir(parents=True)
        (Path(tmp) / "p/s.jsonl").write_text(reply("m1", 10) + reply("m2", 20))
        (side / "agent-a.jsonl").write_text(reply("m1", 10) + reply("m3", 40))  # starts with a copy
        (side / "agent-a.meta.json").write_text(json.dumps({"agentType": "builder", "description": "Build it"}))
        (side / "agent-b.jsonl").write_text(reply("m4", 80))
        (side / "agent-b.meta.json").write_text("[" * 100_000)
        got = tokens.count(Path(tmp))
        (side / "agent-b.meta.json").write_text(json.dumps({"agentType": ["x"], "description": {"y": 1}}))
        odd = tokens.count(Path(tmp))["by_agent"]
        (side / "agent-c.jsonl").write_text(reply("m1", 99))  # only a copy, and a larger one
        copied = {a["agent"]: a["replies"] for a in tokens.count(Path(tmp))["by_agent"]}
        inside = Path(tmp) / "subagents/run"  # the word is in the path above the transcripts
        inside.mkdir(parents=True)
        (inside / "s.jsonl").write_text(reply("m1", 10))
        above = tokens.count(inside)
        for what, line in (("is not an object", "5"), ("has a list as its message", '{"type": "assistant", "message": [1]}'),
                           *((f"has {bad!r} tokens", reply("m1", 1).replace('"output_tokens": 1', f'"output_tokens": {json.dumps(bad)}'))
                             for bad in (-1, 1.5, True, "7")),
                           ("has a list as its id", reply(["m"], 1)), ("is missing: no reply", ""),
                           ("is cut off", reply("m1", 1) + '{"type": "assis'), ("has no id", reply("m1", 1) + reply(None, 9)),
                           ("has no usage", reply("m1", 1) + '{"type": "assistant", "message": {"id": "m2"}}'),
                           ("has a list as its usage", reply("m1", 1) + '{"type": "assistant", "message": {"id": "m2", "usage": []}}'),
                           ("is nested too deep", reply("m1", 1) + "[" * 200_000)):
            (inside / "s.jsonl").write_text(line)
            check(f"tokens: a transcript entry that {what} stops the count", stopped(inside) == "BadTranscripts", stopped(inside))
        check("tokens: no transcripts directory stops the count", stopped(inside / "none") == "BadTranscripts")
        (inside / "s.jsonl").write_text(reply("m1", 1) + "{")
        try:
            where = str(tokens.count(inside)["total"])
        except Exception as exc:
            where = str(exc)
        check("tokens: the message names the file and the line", "s.jsonl, line 2" in where, where)
        (inside / "s.jsonl").write_text(json.dumps({**json.loads(reply("m1", 1)), "text": "a\u2028b\u0085c"},
                                                   ensure_ascii=False) + "\n" + reply("m2", 1))
        check("tokens: a Unicode line break inside a string does not split a reply",
              stopped(inside) == "counted 14", stopped(inside))
        problems = []
        try:
            build.count_tokens(inside, problems, False)
        except TypeError:
            pass
        check("build: transcripts that were not copied whole are not counted", len(problems) == 1, str(problems))
        problems = []
        lost = getattr(build, "count_tokens", lambda *_: {})(inside / "none", problems)
        check("build: a count that stops is a problem of the build, which is still recorded",
              lost.get("replies", 0) is None and lost.get("total", 0) is None and "by_agent" not in lost and len(problems) == 1, str(problems))
    check("tokens: a type or description that is not text is unknown", [
        (a["type"], a["description"]) for a in odd if a["agent"] == "agent-b"] == [("subagent: unknown", None)], json.dumps(odd)[:200])
    check("tokens: a transcript of copies has a row of its own, and the first owner keeps the reply",
          copied == {"s": 2, "agent-a": 1, "agent-b": 1, "agent-c": 0}, json.dumps(copied))
    check("tokens: only the path below the transcripts makes a subagent",
          above["by_agent"][0]["type"] == "main" and above["subagent_files"] == 0)
    seen = {a["agent"]: (a["type"], a["description"], a["replies"], a["output"]) for a in got["by_agent"]}
    check("tokens: each agent has its own replies, type and description", seen == {
        "s": ("main", None, 2, 30), "agent-a": ("subagent: builder", "Build it", 1, 40),
        "agent-b": ("subagent: unknown", None, 1, 80)}, json.dumps(seen))
    check("tokens: the agents add up to the total", all(
        sum(a[k] for a in got["by_agent"]) == got[k] for k in (*tokens.FIELDS, "total", "replies")) and got["total"] == 174)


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
        rec["scores"]["zap"]["high"] += 1
        rec_path.write_text(json.dumps(rec))
        res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(copy)],
                             capture_output=True, text=True)
        rec["scores"]["zap"]["high"] -= 1
        rec["scores"]["code_hardener"]["medium"] += 1
        rec_path.write_text(json.dumps(rec))
        total = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(copy)], capture_output=True, text=True)
        check("rescore: a Code Hardener total that its scanners do not give is a difference",
              total.returncode == 1 and ".code_hardener.medium: record" in total.stdout, total.stdout[-200:])
        rec["scores"]["code_hardener"]["medium"] -= 1
        rec["scores"]["zap"]["high"] += 1
        rec_path.write_text(json.dumps(rec))
        check("rescore: a changed score is a difference", res.returncode == 1 and "DIFF" in res.stdout,
              f"exit {res.returncode}")
        usage = {"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": 3, "cache_creation_input_tokens": 4}
        (rec_path.parent / "transcripts").mkdir()
        (rec_path.parent / "transcripts/s.jsonl").write_text(json.dumps(
            {"type": "assistant", "message": {"id": "m", "usage": usage}}) + "\n")
        side = rec_path.parent / "transcripts/s/subagents"
        side.mkdir(parents=True)
        (side / "agent-a.jsonl").write_text("")
        login = "sk-ant-oat01-" + "Q" * 95
        # A run before this one that cannot be scored must not stop it.
        broken = copy / "prd-a/conductor/run-1"
        shutil.copytree(rec_path.parent, broken)
        (broken / "transcripts/s.jsonl").write_text("{")
        broken_rec = {**rec, "timing": {**rec["timing"], "finished_at": "2000-01-01T01:00:00Z"}}
        (broken / "record.json").write_text(json.dumps(broken_rec))
        res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(copy), "--out", f"{tmp}/one"],
                             capture_output=True, text=True)
        check("rescore --out: a run that cannot be scored does not stop the next one",
              res.returncode == 1 and "2 record(s)" in res.stdout and "s.jsonl, line 1" in res.stdout, res.stdout[-300:])
        shutil.rmtree(broken)
        for what, total, finished, said, want in (
                ("a finished run", 10, "2000-01-01T01:00:00Z", "Build it", 0),
                ("another token total", 11, "2000-01-01T01:00:00Z", "Build it", 1),
                ("no finish time", 10, None, "Build it", 1),
                ("a login in an agent description", 10, "2000-01-01T01:00:00Z", login, 1)):
            (side / "agent-a.meta.json").write_text(json.dumps({"description": said}).replace("sk-", "sk\\u002d"))
            rec["tokens"]["total"] = total
            rec["timing"]["finished_at"] = finished
            rec["schema_version"] = "1.0"
            rec_path.write_text(json.dumps(rec))
            out = Path(tmp) / f"new {what}"
            res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(copy), "--out", str(out)],
                                 capture_output=True, text=True)
            new = out / "prd-a/plain/run-1/record.json"
            kept = json.loads(rec_path.read_text()) == rec
            made = json.loads(new.read_text()) if new.exists() else {}
            clean = login not in res.stdout + res.stderr and not any(
                b"sk-ant-" in f.read_bytes() for f in out.rglob("*") if f.is_file())
            check(f"rescore --out: {what}", res.returncode == want and kept and clean and (
                not new.exists() if want else made["scores"]["zap"]["high"] == rec["scores"]["zap"]["high"] - 1
                and "main + 1 subagent files), 1 replies" in made["tokens"]["source"] and made["schema_version"] == "1.1" and made["tokens"]["by_agent"][0]["total"] == 10
                and made["scores"]["code_hardener"]["scanners"]), res.stdout[-200:] + res.stderr[-200:])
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
    if len(sys.argv) != 2 or not (Path(sys.argv[1]) / "criteria-map.json").exists():
        print("usage: python3 tests/test-harness.py <hidden-tests-dir>", file=sys.stderr)
        return 2
    hidden = Path(sys.argv[1]).resolve()
    coverage_case(hidden)
    tokens_case()
    scanners_case()
    unscored_case(hidden)
    ch_case()
    agents_case()
    pages_case()
    diff_case()
    control_case()
    early_case()
    build_case()
    arms_case()
    sealed_case(hidden)
    seal_commit_case()
    rescore_case(hidden)
    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
