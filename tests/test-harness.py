#!/usr/bin/env python3
"""Offline tests of the W3-10 harness's scoring and counting (PLAN tasks 7, 11, 12).

Usage: python3 tests/test-harness.py <hidden-tests-dir>

  coverage  a known pass/fail pattern on PRD-A gives exactly the expected criteria count,
            and matches what the sealed runner's own summary rule gives
  tokens    duplicate reply entries count once; subagent transcripts are included
  scanners  ZAP riskcodes and Nuclei severities are counted as documented
  unscored  no scored attempt counts every test failed and 0 criteria met
  ch        a Code Hardener record counts only if every requested scanner ran or had
            nothing to scan (an errored or otherwise skipped scanner means ran: false)
  build     the login and token-shaped strings are scrubbed; service-limit events found
  arms      the two arm files differ only in arm-specific fields
  sealed    importing the sealed launcher writes no bytecode into the hidden directory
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
import build  # noqa: E402
import compare  # noqa: E402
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

    def score(change=None, findings=(low, waved), skipped="no_matching_files", status="completed", more=()):
        """The score of a scan whose bandit row is changed, with more result rows added."""
        rows = [{"scanner": "gitleaks", "status": "success", "findingsCount": 0},
                {"scanner": "bandit", "status": "success", "findingsCount": 1, **(change or {})},
                {"scanner": "checkov", "status": "skipped", "findingsCount": 0},
                {"scanner": "never-asked", "status": "skipped", "findingsCount": 0}, *more]
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "code-hardener.json"
            raw.write_text(json.dumps({
                "tool_version": "v", "requested_scanners": req, "findings": list(findings),
                "skipped_scanners": [{"scanner": "checkov", "skipReason": skipped}],
                "scan": {"status": status, "scannerResults": [r for r in rows if r]}}))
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
            ("has no result", score({"scanner": "never-asked", "status": "skipped"}, findings=(waved,))),
            ("has two results", score(more=[{"scanner": "bandit", "status": "success", "findingsCount": 1}]))):
        entry = got["scanners"]["bandit"]
        check(f"ch: a scanner that {what} is errored without numbers, and the others count",
              got["errored_scanners"] == ["bandit"] and got["ran"] and not got["complete"] and got["high"] == 1
              and got["low"] == 0 and entry["reason"] and all(entry[s] is None for s in scoring.SEVERITIES),
              json.dumps(got)[:300])
    check("ch: a skip for another reason is an error", score(skipped="timeout")["errored_scanners"] == ["checkov"])
    added = score(more=[{"scanner": "spectral", "status": "error", "error": "x"}])
    check("ch: a scanner the platform added is held to the same rule",
          added["errored_scanners"] == ["spectral"] and not added["scanners"]["spectral"]["requested"])
    failed = score(status="failed")
    check("ch: a scan that did not complete gives no counts",
          not failed["ran"] and failed["high"] is None and failed["errored_scanners"] == sorted(req))
    crashed = score({"status": "error", "error": "Traceback"})
    records = [{"run_id": r, "scores": {"code_hardener": c}} for r, c in (("a", whole), ("b", crashed))]
    both, left_out = compare.compare(*records)
    check("compare: only scanners that succeeded in both runs, the rest named",
          list(both) == ["gitleaks"] and left_out == {"bandit": ("success", "errored"), "checkov": ("skipped", "skipped")})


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
        usage = {"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": 3, "cache_creation_input_tokens": 4}
        (rec_path.parent / "transcripts").mkdir()
        (rec_path.parent / "transcripts/s.jsonl").write_text(json.dumps(
            {"type": "assistant", "message": {"id": "m", "usage": usage}}) + "\n")
        for total, want in ((10, 0), (11, 1)):
            rec["tokens"]["total"] = total
            rec["schema_version"] = "1.0"
            rec_path.write_text(json.dumps(rec))
            out = Path(tmp) / f"new-{total}"
            res = subprocess.run([str(ROOT / "scripts/rescore.sh"), str(hidden), str(copy), "--out", str(out)],
                                 capture_output=True, text=True)
            new = out / "prd-a/plain/run-1/record.json"
            kept = json.loads(rec_path.read_text()) == rec
            made = json.loads(new.read_text()) if new.exists() else {}
            check(f"rescore --out: a record of {total} tokens, transcripts of 10", res.returncode == want and kept and (
                not made if want else made["schema_version"] == "1.1" and made["tokens"]["by_agent"][0]["total"] == 10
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
    build_case()
    arms_case()
    sealed_case(hidden)
    rescore_case(hidden)
    print(f"{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
