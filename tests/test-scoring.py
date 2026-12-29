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


def asked(*rows) -> list[str]:
    """Saved questions, from (began, ended) or (began, ended, HTTP code, exit status of curl)."""
    return [f"{row[0]:.9f} {(*row, '200')[2]} {(*row, '200', 0)[3]} {row[1]:.9f}" for row in rows]


# A scan from second 100 to 130 of an app that answers all the time, asked every half second.
ANSWERED = {"exit": 0, "ran": [100.0, 130.0], "asked": asked(*((n / 2, n / 2 + 0.01) for n in range(196, 264)))}


def proof_of_answers():
    """unproven() decides from the saved questions and the two times of the scanner's program alone."""
    network, stopped, inside, nothing = "did not answer on the network", "stopped answering", "began and ended during the scan", "nothing shows"
    ok = lambda first, last: [(n / 2, n / 2 + 0.01) for n in range(int(first * 2), int(last * 2))]  # noqa: E731
    lost = lambda *starts: [(s, s + 5, "000", 28) for s in starts]  # noqa: E731
    scan = {"exit": 0, "ran": [100.0, 130.0]}
    cases = [
        ("answers all the time", ok(98, 132), {}, None),
        ("one answer before, one inside and one after a short scan", [(99, 99.1), (100.2, 100.3), (101.1, 101.2)], {"ran": [100.0, 101.0]}, None),
        ("no question at all", [], {}, network),
        ("no answer before the scan", ok(100, 132), {}, network),
        ("an answer that began before the scan and ended in it is none before it", [(99.9, 100.1), *ok(101, 132)], {}, network),
        ("refused connections only", [(n, n + 0.01, "000", 7) for n in range(98, 132)], {}, network),
        ("other codes only", [(n, n + 0.01, "500", 0) for n in range(98, 132)], {}, network),
        ("no answer after the scan", ok(98, 130), {}, stopped),
        ("an answer that began in the scan and ended after it is none after it", [*ok(98, 129.5), (129.9, 130.1)], {}, stopped),
        # review: 200 in the headers, then nothing: curl prints 200 and ends with status 28
        ("200 in the headers, but cut off by the time limit, before", [(98, 103, "200", 28), *ok(103, 132)], {}, network),
        ("200 in the headers, but cut off by the time limit, inside", [(99, 99.1), (100.1, 105.1, "200", 28), (107, 107.1)], {"ran": [100.0, 106.0]}, inside),
        ("200 in the headers, but cut off by the time limit, all through", [*ok(98, 100), *((s, s + 5, "200", 28) for s in (101, 106.5, 112, 117.5, 123)), *ok(130, 132)], {}, stopped),
        ("200 in the headers, but cut off by the time limit, after", [*ok(98, 130), (130.1, 135.1, "200", 28)], {}, stopped),
        # review: a scan of 150 ms
        ("a scan of 150 ms with an answer inside", [(99.9, 99.92), (100.05, 100.07), (100.2, 100.22)], {"ran": [100.0, 100.15]}, None),
        ("a scan of 150 ms between two questions", [(99.9, 99.92), (100.42, 100.44)], {"ran": [100.0, 100.15]}, inside),
        ("answers that only overlap the ends of the scan", [(99, 99.1), (99.9, 100.2), (105.9, 106.2), (107, 107.1)], {"ran": [100.0, 106.0]}, inside),
        ("a scan that ended as it began", ok(98, 132), {"ran": [100.2, 100.2]}, nothing),
        ("one line for all three answers", [(10, 10)], {"ran": [10.0, 10.0]}, nothing),
        ("answers that took no time", [(100, 100), (130, 130)], {}, network),
        # review: a silence after the scanner's exit, while its report is copied
        ("a silence of 8 s wholly after the scan", [*ok(98, 130), *lost(130.1), (138, 138.1)], {}, None),
        ("a silence of 12 s wholly after the scan, however long the cleanup took", [*ok(98, 130), *lost(130.1, 135.6), *ok(142, 151)], {}, stopped),
        ("an answer after the scan that began in time and ended too late", [*ok(98, 130), *lost(130.1), (138, 140.1)], {}, stopped),
        ("a silence of 20 s wholly before the scan", [*ok(70, 75), *lost(75, 80.5, 86), *ok(98, 132)], {}, None),
        ("a silence of 12 s, 9 s of it in the scan", [*ok(98, 121), *lost(121.1, 126.6), (133, 133.1)], {}, None),
        ("a silence of 12 s that began before the scan, 4 s of it in it", [*ok(80, 92), *lost(92.1, 97.6), *ok(104, 132)], {}, None),
        # review: the last question began 9.6 s into the silence and was answered at 14.1 s
        ("a late answer after 14.1 s", [*ok(98, 105), *lost(105.1), (114.6, 119.1), *ok(119.5, 132)], {}, stopped),
        ("a silence of 9.9 s", [*ok(98, 105), (114.3, 114.4), *ok(115, 132)], {}, None),
        ("a silence of 10.1 s", [*ok(98, 105), (114.5, 114.62), *ok(115, 132)], {}, stopped),
        ("a hang of 12 s from the first moment", [*ok(98, 100), *lost(100.1, 105.6), *ok(112, 132)], {}, stopped),
        ("a hang of 12 s up to the last moment", [*ok(98, 118), *lost(118.1, 123.6), *ok(130, 132)], {}, stopped),
        ("nobody asked for 20 s", [*ok(98, 105), *ok(125, 132)], {}, stopped),
        ("a question that ended before it began", [(99, 99.1), (105, 104), (107, 107.1)], {"ran": [100.0, 106.0]}, inside)]
    for what, rows, change, want in cases:
        got = scoring.unproven({**scan, "asked": asked(*rows), **change})
        check(f"proof: {what}: {want or 'proven'}", got is None if want is None else want in str(got), str(got))
    good = ANSWERED["asked"]
    for odd in (None, [], ["old"], "old", 5, True, {}, {"exit": 0}, {"asked": None, "ran": [100.0, 130.0]}, {**scan, "asked": "1 200 0 2"}, {**scan, "asked": {}},
                {**scan, "asked": [*good, "cut"]}, {**scan, "asked": [*good, 5]}, {**scan, "asked": [*good, None]}, {**scan, "asked": [*good, "nan 200 0 nan"]},
                {**scan, "asked": [*good, "1.0 200 0 2.0\n"]}, *({"exit": 0, "asked": good, "ran": ran} for ran in (
                    None, 5, [], [100.0], [100.0, 130.0, 131.0], ["100", "130"], [None, None], [True, True], [130.0, 100.0], [float("nan"), 130.0], [100.0, float("nan")], {"0": 1, "1": 2})),
                *({**scan, "asked": good, "exit": how} for how in (None, "0", [], False)), {"asked": good, "ran": [100.0, 130.0]}):
        got = scoring.unproven(odd)
        check(f"proof: saved data of another shape is no proof ({str(odd)[-60:]})", nothing in str(got), str(got))
    for ran in ([float("-inf"), 130.0], [100.0, float("inf")], [100, 10 ** 400], [-10 ** 400, 130], [-1.0, 130.0], [100.0, 1e300], [False, 130.0]):
        for more in ([], [f"{'9' * 400}.0 200 0 {'9' * 400}.1"]):
            got = scoring.unproven({**scan, "asked": good + more, "ran": ran})
            check(f"proof: impossible times are no proof ({str(ran)[:30]}, {len(more)} long)", nothing in str(got), str(got))
    for line in (f"{'9' * 400}.0 200 0 {'9' * 400}.1", "99999999999.0 200 0 99999999999.1", "inf 200 0 inf", "-1.0 200 0 2.0", "1.0 200 -1 2.0", "1.0 200 256 2.0", f"1.0 200 {'9' * 5000} 2.0",
                 "1.0 2000 0 2.0", "1.0 True 0 2.0", "1e3 200 0 1e4", "1.0 200 0", ""):
        got = scoring.unproven({**scan, "asked": [*good, line]})
        check(f"proof: a line with impossible numbers is no proof ({line[:30]})", nothing in str(got), str(got))
    for how in (10 ** 400, -1, True, float("nan"), 0.0):
        got = scoring.unproven({**scan, "asked": good, "exit": how})
        check(f"proof: an impossible exit status is no proof ({str(how)[:12]})", nothing in str(got), str(got))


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
    rows = ANSWERED["asked"]
    for what, told in (("no word on the app", {"exit": 0}), ("nothing saved at all", None), ("the loopback answer of an older version", {"exit": 0, "app_answered": True, "app_silent_at": []}),
                       ("no answer before the scan", {**ANSWERED, "asked": rows[4:]}), ("no answer during the scan", {**ANSWERED, "ran": [100.1, 100.2]}),
                       ("no answer after the scan", {**ANSWERED, "asked": rows[:-4]}), ("a silence during the scan", {**ANSWERED, "asked": rows[:20] + rows[50:]}),
                       ("a proof of another shape", {**ANSWERED, "asked": True}), ("a list instead of an object", ["old"]), ("text instead of an object", "old"), ("a number instead of an object", 5)):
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
    for what, text in (("a list as the whole file", "[]"), ("text as the whole file", '"old"'), ("null as the whole file", "null"),
                       *((f"{odd!r} as the list of tries", json.dumps({**both, "tries": odd})) for odd in (None, 5, "zap", {"zap": 1}, [5, None, "zap"], [{}], [{"step": "zap"}], [{"step": "zap", "ok": "yes"}]))):
        got = scores({"zap.json": empty, "nuclei.jsonl": "", "scanners.json": text})
        check(f"live: {what} fails the live scanners, not the record", all(got[t]["state"] == "failed" and got[t]["low"] is None for t in ("zap", "nuclei")), str(got))
    got = scores({"zap.json": empty, "nuclei.jsonl": ""}, **both, zap_version=["old"], nuclei_version="n")
    check("live: a version that is no text is unknown", got["zap"]["tool_version"] is None and got["nuclei"]["tool_version"] == "n", str(got))
    got = scores({"zap.json": empty}, app_started=True, zap={"error": "NotAsked"})
    check("live: an app that could not be asked is the reason", got["zap"]["state"] == "failed" and "could not be asked" in got["zap"]["reason"], str(got["zap"]))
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
for case in (proof_of_answers, live_scanners):
    try:
        case()
    except Exception as exc:  # noqa: BLE001 - the old code crashes here; that is a failure, not the end
        check(f"{case.__name__}: no crash", False, f"{type(exc).__name__}: {exc}")
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
