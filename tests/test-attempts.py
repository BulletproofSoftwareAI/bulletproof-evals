#!/usr/bin/env python3
"""How score.py runs attempts and scanners, with every container and scanner replaced by a stand-in.

Usage: python3 tests/test-attempts.py
Exit 0 only if every check passes.
"""
from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import beside  # noqa: E402
import scanners  # noqa: E402
import score  # noqa: E402

failures = []
LAUNCH = '''import json
MAX_RERUNS = 1
def void_run(stdout, stderr): return False
def official_result(prd, stdout, stderr):
    last = json.loads(stdout.splitlines()[-1])
    return last if last.get("function") else None
def official_score(prd, attempts):
    return next((r for r in (official_result(prd, o, e) for o, e, _ in attempts) if r), None)
'''
SCORED = json.dumps({"summary": True, "function": {"passed": 1}, "security": {"passed": 0}})
OWED = json.dumps({"summary": True})  # no score: the sealed rule owes a rerun


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {label}{f': {detail}' if detail and not ok else ''}")
    if not ok:
        failures.append(label)


@contextlib.contextmanager
def replaced(*swaps):
    kept = [(o, n, getattr(o, n)) for o, n, _ in swaps]
    for o, n, v in swaps:
        setattr(o, n, v)
    try:
        yield
    finally:
        for o, n, v in kept:
            setattr(o, n, v)


class Watch:
    def __init__(self, start):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def summary(self):
        return {"at_start": 70, "lowest": 60, "median": 65, "samples": 9, "void": False}


def attempts():
    def run(saved, answers, idle=lambda *a, **k: 70):
        """Score with attempts already saved as (stdout, has an idle reading); (outcome, runs, files)."""
        with tempfile.TemporaryDirectory() as tmp:
            hidden, scans, ran = Path(tmp) / "hidden", Path(tmp) / "scans", []
            hidden.mkdir()
            scans.mkdir()
            (hidden / "launch.py").write_text(LAUNCH)
            for n, (stdout, read) in enumerate(saved, 1):
                for suffix, text in (("stdout.jsonl", stdout + "\n"), ("stderr.txt", ""), ("host-check-after.txt", "exit 0\n")):
                    (scans / f"hidden-tests.attempt-{n}.{suffix}").write_text(text)
                if read:
                    (scans / f"hidden-tests.attempt-{n}.idle.json").write_text(json.dumps(Watch(0).summary()))

            def docker(*args, **_k):
                text = "ok"
                if "/opt/w310/official.py" in args:
                    text = answers[len(ran)]
                    ran.append(1)
                return subprocess.CompletedProcess(args, 0, text, "")
            with replaced((score, "docker", docker), (score, "scorer", lambda *a: contextlib.nullcontext("name")),
                          (score.quiet, "Watch", Watch), (score.quiet, "wait_until_quiet", idle),
                          (score.scoring, "hidden_tests", lambda *a: "scored")):
                try:
                    how = score.hidden_tests("Z", scans, scans, hidden)
                except SystemExit as exc:
                    how = str(exc)
            return how, len(ran), sorted(p.name for p in scans.glob("*.stdout.jsonl"))
    got = run([(SCORED, True)], [SCORED])
    check("attempts: a scored build is not scored again", got[:2] == ("scored", 0), str(got))
    got = run([(SCORED, False)], [SCORED])
    check("attempts: an interrupted attempt without an idle reading is void", got[:2] == ("scored", 1)
          and "hidden-tests.void-1.stdout.jsonl" in got[2], str(got))
    got = run([(OWED, True)], [SCORED])
    check("attempts: a build whose second attempt had to wait goes on with it", got[:2] == ("scored", 1)
          and len(got[2]) == 2, str(got))
    got = run([(OWED, True)] * 3, [SCORED])
    check("attempts: but never beyond the allowed number", got[1] == 0 and "no score" in str(got[0]), str(got))


def scanner_steps():
    def run(ch=(), zap=(), starts=(True, True), ran_before=True):
        """(meta, idle limits asked for, tools run) with each tool failing where its list says False."""
        limits, ran = [], []

        def tool(name, results, value):
            results = iter(results)

            def go(*args, **_k):
                ran.append(name)
                if not next(results, True):
                    raise RuntimeError("tool broke, private text")
                return value
            return go
        begin = iter(starts)
        with tempfile.TemporaryDirectory() as tmp, replaced(
                (score, "scorer", lambda *a: contextlib.nullcontext("name")),
                (score, "start_app", lambda *a: (next(begin), "detail")),
                (score.quiet, "wait_until_quiet", lambda least=60, **k: limits.append(least) or least),
                (scanners, "zap_scan", tool("zap", zap, {"exit": 0})), (scanners, "nuclei_scan", tool("nuclei", (), {"exit": 0})),
                (scanners, "ch_scan", tool("ch", ch, {"scan_id": "s", "scan": {"status": "completed"}})),
                (score, "scan_complete", lambda raw: True)):
            try:
                meta = score.run_scanners("A", Path(tmp), Path(tmp) / "scans", "n", with_ch=True, templates=Path(tmp), app_ran=ran_before)
            except (RuntimeError, TypeError) as exc:
                return f"{type(exc).__name__}: {exc}", limits, ran
            return json.loads((Path(tmp) / "scans/scanners.json").read_text()) and meta, limits, ran
    meta, limits, ran = run()
    check("scanners: start at 30% idle, once each", limits == [30, 30] and ran == ["zap", "nuclei", "ch"], f"{meta} {limits} {ran}")
    meta, limits, ran = run(zap=(False,))
    check("scanners: only the broken one is repeated, at 60%", limits == [30, 60, 30] and ran == ["zap", "nuclei", "zap", "ch"], f"{limits} {ran}")
    meta, limits, ran = run(zap=(False, False), ch=(False, False))
    check("scanners: a broken one is repeated once and stops nothing", ran == ["zap", "nuclei", "zap", "ch", "ch"] and isinstance(meta, dict)
          and [(t["step"], t["ok"]) for t in meta["tries"]] == [("zap", False), ("nuclei", True), ("zap", False), ("code_hardener", False), ("code_hardener", False)]
          and "private" not in json.dumps(meta["tries"]), str(meta))
    meta, limits, ran = run(starts=(False, True))
    check("scanners: an app that ran before gets a second start at 60%", limits == [30, 60, 30] and ran[:2] == ["zap", "nuclei"], f"{limits} {ran}")
    meta, limits, ran = run(starts=(False, True), ran_before=False)
    check("scanners: an app that never ran does not", limits == [30, 30] and ran == ["ch"], f"{limits} {ran}")


def beside_timeout():
    def docker(*args, **k):
        raise subprocess.TimeoutExpired(args, 1, output=b'{"test_id": "Z-X1", "outcome": "pass"}\n', stderr=b"")
    with tempfile.TemporaryDirectory() as tmp, replaced(
            (score, "docker", docker), (score, "scorer", lambda *a: contextlib.nullcontext("name")), (beside.quiet, "Watch", Watch)):
        try:
            ok = beside.run("Z", Path(tmp), Path(tmp), Path(tmp), 70)
            text = (Path(tmp) / "beside.stdout.jsonl").read_text()
        except subprocess.TimeoutExpired as exc:
            ok, text = False, type(exc).__name__
        check("beside: a timeout keeps what was measured", ok and "Z-X1" in text and "stopped" in (Path(tmp) / "beside.stderr.txt").read_text(), text)


def seal_commit():
    with tempfile.TemporaryDirectory() as tmp:
        repo, shallow = Path(tmp) / "repo", Path(tmp) / "shallow"
        slot = repo / "sealed/MANIFEST.sha256"
        slot.parent.mkdir(parents=True)

        def git(*args, at=repo):
            return subprocess.run(["git", "-C", str(at), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                                   *args], capture_output=True, text=True, check=True).stdout.strip()
        git("init", "-q")
        for status in ("SEALED", "UNSEALED", "SEALED"):
            slot.write_text(f"# STATUS: {status}\n" + (f"# tree-sha256: {'a' * 64}\n" if status == "SEALED" else ""))
            git("add", "sealed/MANIFEST.sha256")
            git("commit", "-qm", status)
        with replaced((score, "ROOT", repo)):
            got = score.seal_info()["seal_commit"]
        check("seal: the same set sealed twice names the later commit", got == git("rev-parse", "--short", "HEAD"), got)
        git("clone", "-q", "--depth", "1", f"file://{repo}", str(shallow), at=tmp)
        with replaced((score, "ROOT", shallow)):
            try:
                said = str(score.seal_info())
            except SystemExit as exc:
                said = str(exc)
        check("seal: a shallow clone is refused", "shallow" in said, said)


for case in (attempts, scanner_steps, beside_timeout, seal_commit):
    try:
        case()
    except Exception as exc:  # noqa: BLE001 - on older code a case may crash; that is a failure of the case
        check(f"{case.__name__}: no crash", False, f"{type(exc).__name__}: {exc}")
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
