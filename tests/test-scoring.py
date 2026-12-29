#!/usr/bin/env python3
"""How saved files become scores (harness/scoring.py), on an invented hidden set and invented answers.

Usage: python3 tests/test-scoring.py
Exit 0 only if every check passes.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import runfiles  # noqa: E402
import scoring  # noqa: E402

failures = []
MAP = {"Z-01": ["Z-01-t1", "Z-01-t2"], "Z-02": ["Z-02-t1"], "Z-S01": ["Z-S01-t1"]}
# The invented set's launcher: the last line of an attempt is its summary, as in the sealed one.
LAUNCH = '''import json
def void_run(stdout, stderr): return False
def official_result(prd, stdout, stderr):
    last = json.loads(stdout.splitlines()[-1])
    return last if last.get("summary") else None
def official_score(prd, attempts):
    return next((r for r in (official_result(prd, o, e) for o, e, _ in attempts) if r), None)
'''


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{f': {detail}' if detail and not ok else ''}")
    if not ok:
        failures.append(label)


def score(outcomes: dict, **summary):
    """The scores of one attempt with these outcomes; an error comes back as its text."""
    with tempfile.TemporaryDirectory() as tmp:
        hidden, scans = Path(tmp) / "hidden", Path(tmp) / "scans"
        hidden.mkdir()
        scans.mkdir()
        (hidden / "launch.py").write_text(LAUNCH)
        (hidden / "criteria-map.json").write_text(json.dumps({"PRD-Z": MAP}))
        rows = [{"test_id": t, "outcome": o} for t, o in outcomes.items()]
        last = {"summary": True, "infrastructure": sum(o == "error" for o in outcomes.values()),
                "function": {"passed": 2}, "security": {"passed": 1}, **summary}
        (scans / "hidden-tests.attempt-1.stdout.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in [*rows, {k: v for k, v in last.items() if v is not None}]))
        (scans / "hidden-tests.attempt-1.stderr.txt").write_text("")
        (scans / "hidden-tests.attempt-1.host-check-after.txt").write_text("exit 0\n")
        try:
            return scoring.all_scores("Z", scans, hidden)
        except (runfiles.BadRun, RuntimeError, KeyError) as exc:
            return f"{type(exc).__name__}: {exc}"


def test_scores():
    good = {t: "pass" for ts in MAP.values() for t in ts}
    got = score(good)
    check("tests: all passed", isinstance(got, dict) and (got["hidden_tests"]["passed"], got["hidden_tests"]["total"]) == (3, 3), str(got))
    missing = score({t: o for t, o in good.items() if t != "Z-01-t2"}, function={"passed": 1})
    check("tests: a test without a row counts as failed", isinstance(missing, dict) and
          [missing["hidden_tests"][k] for k in ("passed", "failed", "total")] == [2, 1, 3], str(missing))
    broken = score({**good, "Z-S01-t1": "error"}, security={"passed": 0})
    check("tests: an error in a security test is not a function error",
          isinstance(broken, dict) and broken["hidden_tests"]["errored"] == 0, str(broken))
    broken = score({**good, "Z-02-t1": "error"}, function={"passed": 1})
    check("tests: an error in a function test is", isinstance(broken, dict) and broken["hidden_tests"]["errored"] == 1, str(broken))
    for part in ("function", "security"):
        said = score(good, **{part: None})
        check(f"tests: a sealed summary without its {part} part is an error", str(said).startswith("BadRun") and part in str(said), str(said))
    said = score({**good, "Z-02-t1": "fail"})
    check("tests: a changed outcome is named, not a crash", str(said).startswith("BadRun") and "attempt-1" in str(said), str(said))


ANSWERED = {"exit": 0, "peer_answers": {"before": 1, "during": 3, "after": 1}, "app_silent_at": []}


def live_scanners():
    def scores(files: dict, **meta):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in {"scanners.json": json.dumps(meta), **files}.items():
                (Path(tmp) / name).write_text(text)
            return scoring.scanner_scores(Path(tmp))
    zap = json.dumps({"site": [{"alerts": [{"riskcode": "1"}]}]})
    both = {"app_started": True, "zap": ANSWERED, "nuclei": ANSWERED}
    got = scores({"zap.json": zap, "nuclei.jsonl": '{"info": {"severity": "info"}}\n'}, **both)
    check("live: both measured", got["zap"]["state"] == got["nuclei"]["state"] == "measured" and got["zap"]["low"] == got["nuclei"]["info"] == 1, str(got))
    check("live: a scan that was never made is failed, with a reason", got["code_hardener"]["ran"] is False and got["code_hardener"]["reason"], str(got["code_hardener"]))
    got = scores({}, app_started=False, app_start_detail="log tail with private text")
    check("live: an app that did not start is the reason", got["zap"]["state"] == "failed" and "did not start" in got["zap"]["reason"]
          and got["zap"]["high"] is None and "private" not in json.dumps(got), str(got["zap"]))
    got = scores({"zap.json": '{"site": ', "nuclei.jsonl": '{"info": {}}\n{"cut'}, **both)
    check("live: a cut report gives no number and does not stop the others",
          [got[t]["state"] for t in ("zap", "nuclei")] == ["failed"] * 2 and got["nuclei"]["info"] is None, str(got))
    got = scores({"zap.json": zap}, app_started=True, zap={"error": "RuntimeError"})
    check("live: a report left by an earlier try does not count when the tool crashed", got["zap"]["state"] == "failed" and got["zap"]["low"] is None, str(got["zap"]))
    got = scores({"zap.json": zap}, app_started=False, tries=[{"step": "app", "idle_at_start": 50, "ok": False}])
    check("live: a report that no complete try made does not count", got["zap"]["state"] == "failed" and got["zap"]["low"] is None, str(got["zap"]))
    empty = json.dumps({"site": [{"alerts": []}]})
    for what, told in (("no word on the app", {"exit": 0}), ("nothing saved at all", None), ("the loopback answer of an older version", {"exit": 0, "app_answered": True, "app_silent_at": []}),
                       *((f"no answer {part} the scan", {**ANSWERED, "peer_answers": {**ANSWERED["peer_answers"], part: 0}}) for part in ("before", "during", "after")),
                       ("a silence during the scan", {**ANSWERED, "app_silent_at": ["2000-01-01T00:00:00Z"]}), ("a proof of another shape", {**ANSWERED, "peer_answers": True})):
        for text in ("", "\n", '{"info": {"severity": "low"}}\n'):
            got = scores({"zap.json": empty, "nuclei.jsonl": text}, app_started=True, **({"zap": told, "nuclei": told} if told else {}))
            check(f"live: with {what} no report gives a number ({text.strip()[:6] or repr(text)})", all(
                got[t]["state"] == "failed" and got[t]["low"] is None and got[t]["reason"] for t in ("zap", "nuclei")), str(got))
    for text in ("", "\n"):
        got = scores({"zap.json": empty, "nuclei.jsonl": text}, **both)
        check(f"live: with answers before, during and after the scan nothing found is zero ({text!r})", all(
            got[t]["state"] == "measured" and got[t]["low"] == 0 for t in ("zap", "nuclei")), str(got))
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "scanners.json").write_text('{"cut')
        (Path(tmp) / "zap.json").write_text(zap)
        try:
            state = scoring.scanner_scores(Path(tmp))["zap"]["state"]
        except runfiles.BadRun as exc:
            state = str(exc)
    check("live: a cut list of tries fails the live scanners, not the record", state == "failed", state)
    got = scores({"zap.json": "{}", "nuclei.jsonl": ""}, app_started=True, zap=ANSWERED, nuclei={**ANSWERED, "exit": 2})
    check("live: a report without a site, or a tool that ended with an error, is no clean zero",
          [got[t]["state"] for t in ("zap", "nuclei")] == ["failed"] * 2, str(got))


def beside_score():
    row = '{"test_id": "Z-X1", "outcome": "pass"}\n'
    with tempfile.TemporaryDirectory() as tmp:
        check("beside: not run is no number", scoring.beside_score(Path(tmp)) is None)
        for text, total in ((row + '{"summary": true}\n', 1), (row, None), (row + '{"test_id": "Z-X2", "outc', None)):
            (Path(tmp) / "beside.stdout.jsonl").write_text(text)
            try:
                got = scoring.beside_score(Path(tmp))
            except Exception as exc:  # noqa: BLE001 - the fault this case is about
                got = exc
            check(f"beside: total is {total}{' after a cut-off run' if total is None else ''}", got == {"passed": 1, "total": total}, str(got))


def wrong_types():
    """One field of a wrong type in the Code Hardener answer costs that answer only."""
    row = {"scanner": "trivy", "status": "success", "findingsCount": 0, "evidence": {"targetsAnalyzed": ["Dockerfile"]}}
    raw = {"scan_id": "s", "requested_scanners": ["trivy"], "skipped_scanners": [], "findings": [],
           "scan": {"id": "s", "status": "completed", "scannerResults": [row], "dispositionsSummary": {"totalDismissed": 0},
                    "findingsCount": dict.fromkeys(runfiles.SEVERITIES, 0)}}
    scan = raw["scan"]
    odd = {"a list": [], "text as evidence": {**raw, "scan": {**scan, "scannerResults": [{**row, "evidence": "x"}]}},
           "a number as results": {**raw, "scan": {**scan, "scannerResults": 5}}, "a list as skip reason": {**raw, "scan": {**scan, "scannerResults": [{**row, "skipReason": []  or ["x"]}]}},
           "text as summary": {**raw, "scan": {**scan, "dispositionsSummary": "x"}},
           "an object as finding id": {**raw, "findings": [{"id": {}, "scanId": "s", "scanner": "trivy", "severity": "low", "status": "open"}, {"id": {"a": 1}, "scanId": "s", "scanner": "trivy", "severity": "low", "status": "open"}]}}
    for name, answer in {"the right types": raw, **odd}.items():
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "code-hardener.json").write_text(json.dumps(answer))
            (Path(tmp) / "zap.json").write_text(json.dumps({"site": [{"alerts": []}]}))
            (Path(tmp) / "scanners.json").write_text(json.dumps({"app_started": True, "zap": ANSWERED}))
            try:
                got = scoring.scanner_scores(Path(tmp))
            except Exception as exc:  # noqa: BLE001 - the fault this case is about
                got = {"code_hardener": {"ran": type(exc).__name__}, "zap": {"ran": False}}
        check(f"types: {name}: {'counts' if name == 'the right types' else 'no number, and ZAP still counts'}",
              got["code_hardener"]["ran"] is (name == "the right types") and got["zap"]["ran"] is True, str(got)[:200])


test_scores()
beside_score()
wrong_types()
try:
    live_scanners()
except Exception as exc:  # noqa: BLE001 - the old code crashes here; that is a failure, not the end
    check("live: no crash", False, f"{type(exc).__name__}: {exc}")
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
