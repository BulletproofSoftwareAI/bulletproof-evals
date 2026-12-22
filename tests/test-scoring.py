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


def live_scanners():
    def scores(files: dict, **meta):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in {"scanners.json": json.dumps(meta), **files}.items():
                (Path(tmp) / name).write_text(text)
            return scoring.scanner_scores(Path(tmp))
    zap = json.dumps({"site": [{"alerts": [{"riskcode": "1"}]}]})
    got = scores({"zap.json": zap, "nuclei.jsonl": '{"info": {"severity": "info"}}\n'}, app_started=True)
    check("live: both measured", got["zap"]["state"] == got["nuclei"]["state"] == "measured" and got["zap"]["low"] == got["nuclei"]["info"] == 1, str(got))
    check("live: a scan that was never made is failed, with a reason", got["code_hardener"]["ran"] is False and got["code_hardener"]["reason"], str(got["code_hardener"]))
    got = scores({}, app_started=False, app_start_detail="log tail with private text")
    check("live: an app that did not start is the reason", got["zap"]["state"] == "failed" and "did not start" in got["zap"]["reason"]
          and got["zap"]["high"] is None and "private" not in json.dumps(got), str(got["zap"]))
    got = scores({"zap.json": '{"site": ', "nuclei.jsonl": '{"info": {}}\n{"cut'}, app_started=True)
    check("live: a cut report gives no number and does not stop the others",
          [got[t]["state"] for t in ("zap", "nuclei")] == ["failed"] * 2 and got["nuclei"]["info"] is None, str(got))
    got = scores({"zap.json": zap}, app_started=True, zap={"error": "RuntimeError"})
    check("live: a report left by an earlier try does not count when the tool crashed", got["zap"]["state"] == "failed" and got["zap"]["low"] is None, str(got["zap"]))
    got = scores({"zap.json": "{}", "nuclei.jsonl": ""}, app_started=True, nuclei={"exit": 2})
    check("live: a report without a site, or a tool that ended with an error, is no clean zero",
          [got[t]["state"] for t in ("zap", "nuclei")] == ["failed"] * 2, str(got))


def beside_score():
    row = '{"test_id": "Z-X1", "outcome": "pass"}\n'
    with tempfile.TemporaryDirectory() as tmp:
        check("beside: not run is no number", scoring.beside_score(Path(tmp)) is None)
        for text, total in ((row + '{"summary": true}\n', 1), (row, None)):
            (Path(tmp) / "beside.stdout.jsonl").write_text(text)
            got = scoring.beside_score(Path(tmp))
            check(f"beside: total is {total}{' after a cut-off run' if total is None else ''}", got == {"passed": 1, "total": total}, str(got))


test_scores()
beside_score()
try:
    live_scanners()
except Exception as exc:  # noqa: BLE001 - the old code crashes here; that is a failure, not the end
    check("live: no crash", False, f"{type(exc).__name__}: {exc}")
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
