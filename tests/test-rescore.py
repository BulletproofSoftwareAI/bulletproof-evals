#!/usr/bin/env python3
"""rescore.py, compare.py and the record schema on an invented benchmark: own hidden set, own seal, own runs.

Usage: python3 tests/test-rescore.py   (needs the jsonschema package)
Nothing in here comes from a real run or from the sealed hidden tests. Exit 0 only if every check passes.
"""
from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import jsonschema

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))
import runfiles  # noqa: E402
import scoring  # noqa: E402

SCHEMA = jsonschema.Draft202012Validator(json.loads((ROOT / "runs/schema/run-record.schema.json").read_text()))
failures = []
LAUNCH = '''import json
def void_run(stdout, stderr): return False
def official_result(prd, stdout, stderr):
    last = json.loads(stdout.splitlines()[-1])
    return last if last.get("function") else None
def official_score(prd, attempts):
    return next((r for r in (official_result(prd, o, e) for o, e, _ in attempts) if r), None)
'''


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{f': {detail}' if detail and not ok else ''}")
    if not ok:
        failures.append(label)


def make_run(run: Path, hidden: Path, arm: str, seal: str, crashed=()):
    """An invented scored run; the scanners in `crashed` ended with an error."""
    scans = run / "scans"
    scans.mkdir(parents=True)
    rows = [{"test_id": "A-01-t1", "outcome": "pass"}, {"test_id": "A-S01-t1", "outcome": "fail"},
            {"summary": True, "function": {"passed": 1}, "security": {"passed": 0}}]
    (scans / "hidden-tests.attempt-1.stdout.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (scans / "hidden-tests.attempt-1.stderr.txt").write_text("")
    names = ["one", "two"]
    results = [{"scanner": n, "status": "error" if n in crashed else "success", "findingsCount": 0 if n in crashed or n == "two" else 1,
                "coverageState": "measured", "filesScanned": 1} for n in names]
    found = [] if "one" in crashed else [{"id": "f", "scanId": "s", "scanner": "one", "severity": "low", "status": "open"}]
    (scans / "code-hardener.json").write_text(json.dumps({
        "scan_id": "s", "tool_version": "v", "requested_scanners": names, "skipped_scanners": [], "findings": found,
        "scan": {"id": "s", "status": "completed", "scannerResults": results, "dispositionsSummary": {"totalDismissed": 0},
                 "findingsCount": {s: int(s == "low" and bool(found)) for s in runfiles.SEVERITIES}}}))
    (scans / "scanners.json").write_text(json.dumps({"zap_version": "z", "nuclei_version": "n", "app_started": True,
                                                    **{t: {"exit": 0, "ran": [2.0, 4.0], "asked": ["1.0 200 0 1.1", "3.0 200 0 3.1", "5.0 200 0 5.1"]} for t in ("zap", "nuclei")}}))
    (scans / "zap.json").write_text(json.dumps({"site": [{"alerts": []}]}))
    (scans / "nuclei.jsonl").write_text("")
    record = json.loads((ROOT / "tests/fixtures/run-record.valid.json").read_text())
    record.update(schema_version="1.1", run_id=f"prd-a-{arm}-run-1", prd_id="prd-a", arm=arm, run_index=1,
                  scores=scoring.all_scores("A", scans, hidden), raw_files=runfiles.checksums(scans, run))
    record["seal"]["manifest_tree_sha256"] = seal
    (run / "record.json").write_text(json.dumps(record))
    (run / "build.json").write_text("{}")
    return record


def edit(path: Path, change):
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))


def main():
    with tempfile.TemporaryDirectory() as tmp:
        repo, runs, hidden = Path(tmp) / "repo", Path(tmp) / "runs", Path(tmp) / "hidden"
        for part in ("harness", "scripts", "sealed"):
            shutil.copytree(ROOT / part, repo / part, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(ROOT / "tests/fixtures/MANIFEST.unsealed", repo / "sealed/MANIFEST.sha256")
        hidden.mkdir()
        (hidden / "launch.py").write_text(LAUNCH)
        (hidden / "criteria-map.json").write_text(json.dumps({"PRD-A": {"A-01": ["A-01-t1"], "A-S01": ["A-S01-t1"]}}))
        subprocess.run([str(repo / "scripts/seal.sh"), str(hidden)], check=True, capture_output=True)
        seal = re.search(r"^# tree-sha256: (\w+)$", (repo / "sealed/MANIFEST.sha256").read_text(), re.M).group(1)

        def rescore(*more):
            res = subprocess.run([sys.executable, "-B", str(repo / "harness/rescore.py"), "--hidden", str(hidden), "--runs", str(runs), *map(str, more)],
                                 capture_output=True, text=True)
            return res.returncode, res.stdout + res.stderr
        plain, other = runs / "prd-a/plain/run-1", runs / "prd-a/conductor/run-1"
        record = make_run(plain, hidden, "plain", seal)
        crashed = make_run(other, hidden, "conductor", seal, crashed=("two",))
        for label, r in (("clean", record), ("with a crashed scanner", crashed)):
            check(f"schema: a {label} record is valid", SCHEMA.is_valid(r), str([e.message[:120] for e in SCHEMA.iter_errors(r)]))

        def wrong(change):
            r = copy.deepcopy(crashed)
            change(r["scores"])
            return not SCHEMA.is_valid(r)
        two = lambda s: s["code_hardener"]["scanners"]["two"]  # noqa: E731
        check("schema: a failed scanner with a number is refused", wrong(lambda s: two(s).update(high=0)))
        check("schema: a failed scanner with a dismissed count is refused", wrong(lambda s: two(s).update(dismissed=1)))
        check("schema: a failed scanner without a reason is refused", wrong(lambda s: two(s).update(reason="")))
        check("schema: a measured scanner without a number is refused", wrong(lambda s: s["zap"].update(high=None)))
        check("schema: complete with a failed scanner is refused", wrong(lambda s: s["code_hardener"].update(complete=True)))
        check("schema: failed and ran is refused", wrong(lambda s: s["zap"].update(state="failed", **dict.fromkeys(runfiles.SEVERITIES))))
        check("schema: measured and not ran is refused", wrong(lambda s: s["zap"].update(ran=False)))
        check("schema: a measured scanner without a dismissed count is refused", wrong(lambda s: s["code_hardener"]["scanners"]["one"].update(dismissed=None)))
        check("schema: totals of a scan that did not run are refused", wrong(lambda s: s["code_hardener"].update(ran=False)))
        for part in ("state", "scanners"):
            check(f"schema: today's format without {part} is refused", wrong(lambda s: s["zap" if part == "state" else "code_hardener"].pop(part)))
        check("schema: today's format without checksums is refused", not SCHEMA.is_valid({k: v for k, v in crashed.items() if k != "raw_files"}))
        code, said = rescore()
        check("rescore: both runs reproduce", code == 0 and "2 record(s), 0 with a difference" in said, said)
        out = Path(tmp) / "again"
        old = (plain / "record.json").read_bytes()
        code, said = rescore("--out", out)
        new = out / "prd-a/plain/run-1/record.json"
        check("rescore: writes a new valid record beside the old one", code == 0 and new.exists() and SCHEMA.is_valid(json.loads(new.read_text()))
              and (plain / "record.json").read_bytes() == old, said)
        res = subprocess.run([sys.executable, "-B", str(repo / "harness/rescore.py"), "--hidden", str(hidden), "--runs", str(out), "--raw", str(runs)],
                             capture_output=True, text=True)
        check("rescore: the new records can be checked against the old raw answers", res.returncode == 0 and "2 record(s), 0 with" in res.stdout, res.stdout + res.stderr)
        code, said = rescore("--out", out)
        check("rescore: never overwrites", code == 1 and "exists already" in said, said)
        edit(plain / "record.json", lambda r: r["scores"]["zap"].update(high=1))
        code, said = rescore()
        check("rescore: a changed score is a difference", code == 1 and "zap.high" in said, said)
        code, said = rescore("--out", Path(tmp) / "nowhy")
        check("rescore: a new record that differs is not written without a reason", code == 1 and "--why" in said
              and not (Path(tmp) / "nowhy/prd-a/plain/run-1/record.json").exists(), said)
        code, said = rescore("--out", Path(tmp) / "why", "--why", "the count was wrong")
        made = Path(tmp) / "why/prd-a/plain/run-1/record.json"
        made = json.loads(made.read_text()) if made.exists() else {}
        same = Path(tmp) / "why/prd-a/conductor/run-1/record.json"
        check("rescore: with one it says what changed and why", SCHEMA.is_valid(made) and made["replaces"]["reason"] == "the count was wrong"
              and any("zap.high" in d for d in made["replaces"]["differences"]) and same.exists() and "replaces" not in json.loads(same.read_text()), said)
        (plain / "record.json").write_bytes(old)
        (plain / "scans/zap.json").write_text(json.dumps({"site": [{"alerts": []}], "x": 1}))
        code, said = rescore()
        check("rescore: a changed raw file is named although the scores are equal", code == 1 and "scans/zap.json" in said, said)
        code, said = rescore("--out", Path(tmp) / "raw")
        check("rescore: no new record for a changed raw file without a reason", "--why" in said and not (Path(tmp) / "raw/prd-a/plain/run-1/record.json").exists(), said)
        code, said = rescore("--out", Path(tmp) / "raw2", "--why", "known")
        made = json.loads((Path(tmp) / "raw2/prd-a/plain/run-1/record.json").read_text())
        check("rescore: with one it keeps the old checksum", record["raw_files"]["scans/zap.json"] in str(made.get("replaces")), str(made.get("replaces")))
        counts = {**dict.fromkeys(("input", "output", "cache_read", "cache_creation"), 1), "total": 4, "subagent_files": 0, "replies": 1}
        (plain / "build.json").write_text(json.dumps({"tokens": counts}))
        code, said = rescore("--out", Path(tmp) / "tok")
        check("rescore: a token count that differs is a difference", "tokens.total" in said, said)
        numbers = {k: counts[k] for k in ("input", "output", "cache_read", "cache_creation", "total")}
        edit(plain / "record.json", lambda r: r["tokens"].update(numbers))
        raw_as_it_was = (plain / "scans/zap.json").read_text()
        (plain / "scans/zap.json").write_text(json.dumps({"site": [{"alerts": []}]}))
        code, said = rescore()
        check("rescore: token counts that build.json confirms reproduce", code == 0, said)
        for split in ("by_agent", "by_phase"):
            before = (plain / "record.json").read_text()
            (plain / "build.json").write_text(json.dumps({"tokens": {**counts, "by_agent": {}, "by_phase": {}, split: {"1": {"total": 4}}}}))
            code, said = rescore()
            check(f"rescore: a record without {split} is no difference", code == 0, said)
            edit(plain / "record.json", lambda r: r["tokens"].update({split: {"2": {"total": 4}}}))
            code, said = rescore()
            check(f"rescore: another {split} is a difference in both places", code == 1 and f"tokens.{split}.1" in said and f"tokens.{split}.2" in said, said)
            (plain / "record.json").write_text(before)
        for label, text in (("without its token counts", "{}"), ("that is missing", None)):
            (plain / "build.json").unlink()
            if text:
                (plain / "build.json").write_text(text)
            code, said = rescore("--out", Path(tmp) / f"lost {label}")
            check(f"rescore: a build.json {label} leaves the record's counts unconfirmed, and that is said", code == 1 and "no token count to compare" in said
                  and "OK   prd-a/plain" not in said and not (Path(tmp) / f"lost {label}/prd-a/plain/run-1/record.json").exists(), said)
        (plain / "scans/zap.json").write_text(raw_as_it_was)
        (plain / "record.json").write_bytes(old)
        (plain / "build.json").write_text(json.dumps({"final_message": "sk-" + "ant-oat01-" + "x" * 30}))
        code, said = rescore()
        check("rescore: a login in build.json is found", "build.json: holds text shaped like a login" in said, said)
        (plain / "build.json").write_text("{}")
        edit(plain / "record.json", lambda r: r["scores"]["zap"].update(tool_version="sk-" + "ant-oat01-" + "y" * 30))
        code, said = rescore()
        check("rescore: a login in a score is not printed", "tool_version" in said and "y" * 30 not in said, said)
        (plain / "record.json").write_bytes(old)
        for name, text in (("record.json", '{"cut'), ("scans/hidden-tests.attempt-1.stdout.jsonl", '{"test_id": "A-01-t1", "outcome": "fail"}\n{"cut'), ("record.json", "{}")):
            kept = (other / name).read_text()
            (other / name).write_text(text)
            code, said = rescore()
            check(f"rescore: a broken {name} ({text[:6]}) is named and the next run is still done", code == 1 and "2 record(s)" in said
                  and "prd-a/conductor/run-1" in said and "Traceback" not in said and "prd-a/plain/run-1" in said, said[-400:])
            (other / name).write_text(kept)
        text = json.dumps({**json.loads(old), "completion": {"completed": False, "reason": "sk-" + "ant-oat01-" + "x" * 30}})
        (plain / "record.json").write_text(text.replace("sk-ant", "sk\\u002dant"))
        code, said = rescore()
        check("rescore: a login in a record is found and not repeated", code == 1 and "login" in said and "x" * 30 not in said, said)
        (plain / "record.json").write_bytes(old)
        (plain / "scans/zap.json").write_text(json.dumps({"site": [{"alerts": []}]}))
        for label, change, words in (("of an unknown PRD", {"prd_id": "prd-x"}, "prd-x"), ("without a PRD", {"prd_id": None}, "None"),
                                     ("made under another seal", {"seal": {**record["seal"], "manifest_tree_sha256": "b" * 64}}, "another seal"),
                                     ("without a seal", {"seal": None}, "another seal")):
            edit(plain / "record.json", lambda r: r.update(change))
            code, said = rescore("--out", Path(tmp) / f"refused {label}", "--why", "x")
            check(f"rescore: a record {label} is refused by name, and no new one is written", code == 1 and words in said and "DIFF prd-a/plain/run-1" in said
                  and "cannot be scored" not in said and not (Path(tmp) / f"refused {label}/prd-a/plain/run-1/record.json").exists(), said)
            (plain / "record.json").write_bytes(old)
        edit(plain / "record.json", lambda r: r.update(prd_id="fixture-prd", seal={**r["seal"], "manifest_tree_sha256": "b" * 64}))
        code, said = rescore()
        check("rescore: the fixture PRD, without hidden tests, needs no seal", code == 0, said)
        (plain / "record.json").write_bytes(old)
        (hidden / "launch.py").write_text(LAUNCH + "\n")
        code, said = rescore()
        check("rescore: a changed hidden file stops everything", code == 3 and "nothing was scored" in said, said)

        def compare(a, b):
            res = subprocess.run([sys.executable, "-B", str(repo / "harness/compare.py"), str(a / "record.json"), str(b / "record.json")], capture_output=True, text=True)
            return res.returncode, res.stdout + res.stderr
        code, said = compare(plain, other)
        check("compare: a scanner that crashed on one side is refused by name and reason", code == 1 and "NOT COMPARED two" in said and "ended with an error" in said, said)
        check("compare: the total holds what both measured", [line.split() for line in said.splitlines() if line.startswith("total")] == ["total of 3 scanners 0/0/0/1/0 0/0/0/1/0".split()], said)
        code, said = compare(plain, plain)
        check("compare: nothing refused is exit 0", code == 0 and "NOT COMPARED" not in said and "total of 4 scanners" in said, said)
        kept = (other / "record.json").read_text()
        edit(other / "record.json", lambda r: r["scores"]["zap"].update(tool_version="another"))
        code, said = compare(plain, other)
        check("compare: two versions of a scanner are not compared", code == 1 and "NOT COMPARED zap" in said and "another" in said, said)
        for run in (plain, other):
            edit(run / "record.json", lambda r: r["scores"]["zap"].update(tool_version=None))
        code, said = compare(plain, other)
        check("compare: two unknown versions are not the same version", "NOT COMPARED zap" in said, said)
        (plain / "record.json").write_bytes(old)
        edit(other / "record.json", lambda r: r.update(prd_id="prd-b"))
        code, said = compare(plain, other)
        check("compare: two different PRDs are refused", code != 0 and "different PRDs" in said and "total" not in said, said)
        (other / "record.json").write_text(kept)
        unread = lambda r: r["scores"].update(code_hardener={**scoring.scanner_scores(Path(tmp) / "none")["code_hardener"]})  # noqa: E731
        edit(plain / "record.json", unread)
        code, said = compare(plain, other)
        check("compare: with no answer of Code Hardener in one run its scanners are refused with that reason", code == 1 and "NOT COMPARED one: prd-a-plain-run-1 failed (no scan was saved)" in said
              and "NOT COMPARED code_hardener" not in said, said)
        edit(other / "record.json", unread)
        code, said = compare(plain, other)
        check("compare: with none in both runs Code Hardener itself is refused with its reason", code == 1 and "NOT COMPARED code_hardener" in said
              and said.count("no scan was saved") == 2 and "total of 2 scanners" in said, said)
        (plain / "record.json").write_bytes(old)
        (other / "record.json").write_text(kept)
        edit(other / "record.json", lambda r: r.update(schema_version="1.0"))
        code, said = compare(plain, other)
        check("compare: an old record is refused with the way out", code != 0 and "rescore" in said and "Traceback" not in said, said)


main()
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
