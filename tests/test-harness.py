#!/usr/bin/env python3
"""Offline tests of the W3-10 harness's scoring and counting (PLAN tasks 7, 11, 12).

Usage: python3 tests/test-harness.py <hidden-tests-dir>
       python3 tests/test-harness.py --without-hidden-tests   (CI: names each case it cannot run)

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
  rescore   scripts/rescore.sh reproduces the committed fixture record (exit 0; with a newer
            seal than the fixture's, only the criteria total may differ); a changed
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
import scoring  # noqa: E402
import tokens  # noqa: E402

failures = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{': ' + detail if detail else ''}")
    if not ok:
        failures.append(label)


def coverage_case(hidden: Path):
    cmap = json.loads((hidden / "criteria-map.json").read_text())["PRD-A"]
    # A security criterion, whatever the hidden set calls its own: the last is the failing one.
    cmap = {**{c: t for c, t in cmap.items() if "-S" not in c}, "A-S98": ["A-S98-t1"], "A-S99": ["A-S99-t1"]}
    failing = {"A-02-t2", "A-05-t1", "A-10-t2", "A-S99-t1"}  # A-02 and A-10 have other tests that pass
    rows = [{"prd": "PRD-A", "test_id": t, "criterion": c,
             "outcome": "fail" if t in failing else "pass", "phase": "assertion",
             "seconds": 0.1, "detail": ""} for c, ts in cmap.items() for t in ts]
    total = len(cmap) - 2
    expected = total - 3
    with tempfile.TemporaryDirectory() as tmp:
        scans = Path(tmp)
        passed = sum(r["outcome"] == "pass" and "-S" not in r["test_id"] for r in rows)
        summary = {"prd": "PRD-A", "summary": True, "tests": len(rows), "infrastructure": 0, "blocked": 0,
                   "official": True, "function": {"criteria": total, "passed": expected},
                   "security": {"criteria": 2, "passed": 1}}
        made = scans / "hidden"
        shutil.copytree(hidden, made)
        (made / "criteria-map.json").write_text(json.dumps({"PRD-A": cmap}))
        (scans / "hidden-tests.attempt-1.stdout.jsonl").write_text(
            "".join(json.dumps(r) + "\n" for r in rows) + json.dumps(summary) + "\n")
        (scans / "hidden-tests.attempt-1.stderr.txt").write_text(
            "w310: application code started in PRD-A (A-01-t1)\n")
        (scans / "hidden-tests.attempt-1.host-check-after.txt").write_text("exit 0\nhost check passed\n")
        got = scoring.all_scores("A", scans, made)
        (scans / "hidden-tests.attempt-1.stdout.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows)
            + json.dumps({**summary, "security": {"criteria": 2, "passed": 2}}) + "\n")
        try:
            wrong = scoring.all_scores("A", scans, made)
        except RuntimeError as exc:
            wrong = str(exc)
    cov = got["requirement_coverage"]
    check("coverage: security is its own number", (cov["security_met"], cov["security_total"]) == (1, 2), str(cov))
    check("coverage: a sealed summary that disagrees is an error", "disagrees" in str(wrong), str(wrong))
    check("coverage: known pattern gives the expected count",
          cov["criteria_met"] == expected and cov["criteria_total"] == total,
          f"{cov['criteria_met']}/{cov['criteria_total']}, expected {expected}/{total}")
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
    cmap = json.loads((hidden / "criteria-map.json").read_text())["PRD-A"]
    security = sum("-S" in c for c in cmap)
    tests = sum(map(len, cmap.values())) - security  # one test each
    with tempfile.TemporaryDirectory() as tmp:
        h = scoring.hidden_tests("A", Path(tmp), hidden)
        cov = scoring.coverage("A", Path(tmp), hidden, h["_attempt"], h["_result"])
    check("unscored: every test failed, 0 criteria met",
          (h["ran"], h["passed"], h["failed"], h["total"], cov["criteria_met"], cov["criteria_total"],
           cov["security_met"], cov["security_total"])
          == (False, 0, tests, tests, 0, len(cmap) - security, 0, security), f"{h['passed']}/{h['total']}, {cov['criteria_met']}")


def ch_case():
    req = ["gitleaks", "checkov"]
    def rec(statuses, skipped):
        return {"requested_scanners": req, "skipped_scanners": skipped,
                "scan": {"status": "completed",
                         "scannerResults": [{"scanner": k, "status": v} for k, v in statuses.items()]}}
    nofiles = [{"scanner": "checkov", "skipReason": "no_matching_files"}]
    check("ch: success plus no-files skip counts", scoring.ch_complete(
        rec({"gitleaks": "success", "checkov": "skipped"}, nofiles)))
    check("ch: an errored scanner does not count", not scoring.ch_complete(
        rec({"gitleaks": "error", "checkov": "skipped"}, nofiles)))
    check("ch: a skip for another reason does not count", not scoring.ch_complete(
        rec({"gitleaks": "success", "checkov": "skipped"},
            [{"scanner": "checkov", "skipReason": "timeout"}])))
    check("ch: a missing scanner or unreadable skip list does not count",
          not scoring.ch_complete(rec({"gitleaks": "success"}, nofiles))
          and not scoring.ch_complete(rec({"gitleaks": "success", "checkov": "success"},
                                          "dispositions unavailable")))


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


def quiet_case(hidden: Path):
    """A busy host stops scoring before any container; the idle figures of a run are kept."""
    import contextlib
    import quiet
    import score
    check("quiet: starts at the limit", quiet.wait_until_quiet(iter([10, 60]).__next__, wait=9) == 60)
    try:
        quiet.wait_until_quiet(lambda: 59.9, wait=0)
        stopped = ""
    except SystemExit as exc:
        stopped = str(exc)
    check("quiet: a busy host is refused", "nothing run" in stopped, stopped)
    with quiet.Watch(70, iter([40, 10, 30]).__next__, every=0.01) as watch:
        watch.thread.join(0.3)
    got = watch.summary()
    check("quiet: start, lowest and median are kept",
          (got["at_start"], got["lowest"], got["median"], got["samples"]) == (70, 10, 30, 3), json.dumps(got))
    check("quiet: a median of 30% counts, below it or without a reading is void",
          not got["void"] and quiet.Watch(70).summary()["void"])
    used = []

    @contextlib.contextmanager
    def no_container(*_a):
        used.append("container")
        raise RuntimeError("a container was started")
        yield

    kept = score.scorer, quiet.idle_percent, quiet.wait_until_quiet
    score.scorer = no_container
    quiet.wait_until_quiet = lambda: kept[2](lambda: 5, wait=0)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            score.hidden_tests("A", Path(tmp) / "build", Path(tmp) / "scans", hidden)
        how = "returned"
    except (SystemExit, RuntimeError) as exc:
        how = str(exc)
    finally:
        score.scorer, quiet.idle_percent, quiet.wait_until_quiet = kept
    check("quiet: score.py refuses a busy host before any container starts", not used and "too busy" in how, how)


def busy_attempt_case(hidden: Path):
    """An attempt on a host that became busy is void whatever its result, and is repeated at most twice."""
    import contextlib
    import score

    def run(medians, scans):
        left, ran = list(medians), []

        class Watch:
            def __init__(self, start):
                self.median = left.pop(0)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass

            def summary(self):
                return {"at_start": 70, "lowest": 1, "median": self.median, "samples": 9, "void": self.median < 30}

        def docker(*args, **_k):
            text = "host check passed"
            if "/opt/w310/official.py" in args:
                ran.append(1)
                text = json.dumps({"prd": "PRD-A", "summary": True, "official": True, "function": {"passed": len(ran)}})
            return subprocess.CompletedProcess(args, 0, text, "")

        fakes = {"docker": docker, "scorer": lambda *a: contextlib.nullcontext("name")}
        kept = {k: getattr(score, k) for k in fakes}, score.quiet.Watch, score.quiet.wait_until_quiet, scoring.hidden_tests
        for k, v in fakes.items():
            setattr(score, k, v)
        score.quiet.Watch, score.quiet.wait_until_quiet = Watch, lambda: 70
        scoring.hidden_tests = lambda letter, scans, hidden: "scored"
        try:
            how = score.hidden_tests("A", scans, scans, hidden)
        except SystemExit as exc:
            how = str(exc)
        finally:
            for k, v in kept[0].items():
                setattr(score, k, v)
            score.quiet.Watch, score.quiet.wait_until_quiet, scoring.hidden_tests = kept[1:]
        return how, len(ran)

    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp) / "a", Path(tmp) / "b"
        got = run([29, 10, 30], a)
        kept_result = json.loads((a / "hidden-tests.attempt-1.stdout.jsonl").read_text())["function"]["passed"]
        check("busy: two void attempts are repeated, the third counts",
              got == ("scored", 3) and kept_result == 3 and (a / "hidden-tests.void-2.stdout.jsonl").exists(), str(got))
        got = run([29, 10, 5], b)
        check("busy: after three void attempts the build is not scored",
              got[1] == 3 and got[0].startswith("not scored") and not list(b.glob("hidden-tests.attempt-*")), str(got))
        got = run([90], b)
        check("busy: a new start gives no further repeats", got[1] == 0 and got[0].startswith("not scored"), str(got))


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
    last = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else res.stderr[-200:]
    first_set = "c1be3e5e45bb1d05299af131616315a895a293fb4564922b85b21b0205540c7e"  # tree hash, commit 14b40ff
    if f"# tree-sha256: {first_set}\n" in (ROOT / "sealed/MANIFEST.sha256").read_text():
        check("rescore: committed fixture record reproduces", res.returncode == 0, last)
    else:
        # EXPECTED until the scoring redesign: the fixture was scored with the first hidden set,
        # which had no security criteria. A new fixture would publish hidden test ids while the
        # benchmark is open. The security number must be the only difference; anything else fails.
        total = sum("-S" in c for c in json.loads((hidden / "criteria-map.json").read_text())["PRD-A"])
        diffs = [line.strip() for line in res.stdout.splitlines() if " != recomputed " in line]
        check("rescore: EXPECTED difference, the fixture is from the replaced seal (security number only)",
              res.returncode == 1
              and diffs == [".requirement_coverage.security_met: record None != recomputed 0",
                            f".requirement_coverage.security_total: record None != recomputed {total}"],
              f"{last}; {diffs}")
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


# In the order they run. A case with True needs the hidden tests, which are not in this repository.
CASES = [(coverage_case, True), (tokens_case, False), (scanners_case, False), (unscored_case, True),
         (ch_case, False), (build_case, False), (arms_case, False), (sealed_case, True), (quiet_case, True),
         (busy_attempt_case, True), (seal_commit_case, False), (rescore_case, True)]


def main() -> int:
    without = sys.argv[1:] == ["--without-hidden-tests"]
    if not without and (len(sys.argv) != 2 or not (Path(sys.argv[1]) / "criteria-map.json").exists()):
        print("usage: python3 tests/test-harness.py <hidden-tests-dir> | --without-hidden-tests", file=sys.stderr)
        return 2
    skipped = []
    for case, needs_hidden in CASES:
        if not needs_hidden:
            case()
        elif without:
            skipped.append(case.__name__.removesuffix("_case"))
            print(f"NOT RUN HERE {skipped[-1]}: needs the hidden tests, which are not in this repository")
        else:
            case(Path(sys.argv[1]).resolve())
    print(f"{len(failures)} failure(s)" + (f"; {len(skipped)} of {len(CASES)} cases NOT RUN HERE: {', '.join(skipped)}" if skipped else ""))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
