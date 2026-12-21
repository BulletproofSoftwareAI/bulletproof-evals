#!/usr/bin/env python3
"""Offline tests of the W3-10 harness's scoring and counting (PLAN tasks 7, 11, 12).

Usage: python3 tests/test-harness.py <hidden-tests-dir>

  coverage  a known pass/fail pattern on PRD-A gives exactly the expected criteria count,
            and matches what the sealed runner's own summary rule gives
  tokens    duplicate reply entries count once; subagent transcripts are included
  scanners  ZAP riskcodes and Nuclei severities are counted as documented
  rescore   scripts/rescore.sh reproduces the committed fixture record (exit 0); a changed
            score is reported as a difference (exit 1); one changed byte in a hidden-test
            file stops it before anything is scored (exit 3)
Exit 0 only if every case passes.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))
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
        check("rescore: a changed score is a difference", res.returncode == 1 and "DIFF" in res.stdout,
              f"exit {res.returncode}")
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
    rescore_case(hidden)
    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
