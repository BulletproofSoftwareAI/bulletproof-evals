#!/usr/bin/env python3
"""How score.py runs attempts and scanners, with every container and scanner replaced by a stand-in.

Usage: python3 tests/test-attempts.py
Exit 0 only if every check passes.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
    def run(saved, answers, idle=lambda *a, **k: 70, made_of="1"):
        """Score with attempts already saved as (stdout, has an idle reading); (outcome, runs, files).
        made_of: the content of the build the saved attempts are of, or None if that was not noted."""
        with tempfile.TemporaryDirectory() as tmp:
            hidden, scans, build, ran = Path(tmp) / "hidden", Path(tmp) / "scans", Path(tmp) / "build", []
            for folder in (hidden, scans, build):
                folder.mkdir()
            if saved and made_of:
                (build / "app.py").write_text(made_of)
                (scans / "hidden-tests.build.json").write_text(json.dumps({"build_sha256": score.runfiles.digest(build)}))
            (build / "app.py").write_text("1")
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
                    how = score.hidden_tests("Z", build, scans, hidden)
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
    first = run([], [OWED] * 3)
    check("attempts: the start that uses up the last one ends as a restart does, with no score", first[1] == 3
          and str(first[0]).partition(" holds ")[2] == str(got[0]).partition(" holds ")[2] != "", f"{first} {got}")
    for state, stdout, read in (("scored", SCORED, True), ("owed", OWED, True), ("interrupted", OWED, False)):
        got = run([(stdout, read)], [SCORED], made_of="2")
        check(f"attempts: {state} ones of a build with other content are not used, and stay as they are", got[1] == 0 and "other content" in str(got[0])
              and got[2] == ["hidden-tests.attempt-1.stdout.jsonl"], str(got))
    got = run([(SCORED, True)], [SCORED], made_of=None)
    check("attempts: nor are ones that do not say which build they are of", got[1] == 0 and "older format" in str(got[0]), str(got))


def zero_score():
    """A build that passes nothing in the last allowed attempt: a zero, by the real reader and in the written record."""
    import types
    cmap = {"A-01": ["A-01-t1", "A-01-t2"], "A-S01": ["A-S01-t1"]}
    zero = "".join(json.dumps(r) + "\n" for r in [*({"test_id": t, "outcome": "fail"} for ts in cmap.values() for t in ts),
                                                  {"summary": True, "function": {"passed": 0}, "security": {"passed": 0}}])
    answers = iter([OWED, OWED, zero])
    with tempfile.TemporaryDirectory() as tmp:
        run, hidden = Path(tmp) / "run", Path(tmp) / "hidden"
        for folder in (run / "scans", run / "workspace", hidden):
            folder.mkdir(parents=True)
        (hidden / "launch.py").write_text(LAUNCH)
        (hidden / "criteria-map.json").write_text(json.dumps({"PRD-A": cmap}))
        (run / "build.json").write_text(json.dumps({
            "image_id": score.load_arm("plain")["image_id"], "stopped_by_harness": False, "claude_exit_code": 0, "stream_result": {"subtype": "success"}, "started_at": "2000-01-01T00:00:00Z",
            "finished_at": "2000-01-01T00:01:00Z", "wall_clock_seconds": 60, "interventions": [], "tokens": None, "problems": []}))
        a = types.SimpleNamespace(prd="prd-a", arm="plain", run=1, claims_done="yes", claims_quote="", interventions="[]", hidden=hidden)
        with replaced((score, "docker", lambda *args, **_k: subprocess.CompletedProcess(args, 0, next(answers) if "/opt/w310/official.py" in args else "ok", "")),
                      (score, "scorer", lambda *a: contextlib.nullcontext("name")), (score.quiet, "Watch", Watch), (score.quiet, "wait_until_quiet", lambda **k: 70),
                      (score, "seal_info", lambda: {"manifest_tree_sha256": "a" * 64, "seal_commit": "abcdef1"})):
            read = score.hidden_tests("A", run / "workspace", run / "scans", hidden)
            made = json.loads(score.write_record(a, run, run / "scans", "OK: x", {"app_started": True, "tries": []}).read_text())["scores"]
    want = {"ran": True, "passed": 0, "failed": 2, "errored": 0, "total": 2, "raw_output_path": "scans/hidden-tests.attempt-3.stdout.jsonl"}
    check("attempts: a score of zero in the last one is read as a zero that was scored", {k: read[k] for k in want} == want, str(read))
    check("record: and is written as that", made["hidden_tests"] == want and made["requirement_coverage"]["criteria_met"] == 0
          and made["requirement_coverage"]["security_met"] == 0, str(made))


def killed_attempts():
    """An official run that is killed uses up one of the repeats, however often the operator starts again."""
    class Killed(BaseException):
        pass
    with tempfile.TemporaryDirectory() as tmp:
        hidden, scans, build, ran = Path(tmp) / "hidden", Path(tmp) / "scans", Path(tmp) / "build", []
        hidden.mkdir()
        build.mkdir()
        (hidden / "launch.py").write_text(LAUNCH)

        def docker(*args, **_k):
            if "/opt/w310/official.py" in args:
                ran.append(1)
                raise Killed
            return subprocess.CompletedProcess(args, 0, "ok", "")
        said = ""
        for _ in range(5):
            with replaced((score, "docker", docker), (score, "scorer", lambda *a: contextlib.nullcontext("name")), (score.quiet, "Watch", Watch),
                          (score.quiet, "wait_until_quiet", lambda *a, **k: 70)), contextlib.suppress(Killed):
                try:
                    score.hidden_tests("Z", build, scans, hidden)
                except SystemExit as exc:
                    said = str(exc)
        check("attempts: a killed attempt is void and uses up a repeat", len(ran) == 3 and said.startswith("not scored"), f"{len(ran)} runs, {said}")


def clock():
    """A stand-in for the time module: only sleep() lets time pass."""
    now = [0.0]
    return type("Clock", (), {"now": now, "monotonic": staticmethod(lambda: now[0]), "sleep": staticmethod(lambda s: now.__setitem__(0, now[0] + s))})


def scanner_steps():
    good = {"zap": '{"site": [{"alerts": []}]}', "nuclei": ""}

    def run(ch=(), zap=(), nuclei=(), starts=(), app_ran=True, busy=(), scans=None, alive=()):
        """(meta or how it ended, idle limits asked for, tools run). Per try of a tool: True, or False (it breaks), an exit
        code, or the text of its report. busy: which waits find a busy host. alive: does the app answer after each scan."""
        limits, ran, alive = [], [], iter(alive)

        def tool(name, results):
            results = iter(results)

            def go(*args, **_k):
                ran.append(name)
                how = next(results, True)
                if how is False:
                    raise RuntimeError("tool broke, private text")
                if name != "ch":
                    args[-1].write_text(how if isinstance(how, str) else good[name])
                return {"exit": how if type(how) is int else 0, "ran": [2, 4], "scan_id": "s", "scan": {"status": "completed"}}
            return go

        def quiet_at(least=60, **_k):
            limits.append(least)
            if len(limits) in busy:
                sys.exit("the host is too busy")
            return least
        begin = iter(starts)

        def peer(*_a):  # asks before, within and after every scan of these stand-ins
            rows = ["1.0 200 0 1.1", "3.0 200 0 3.1", f"5.0 {200 if next(alive, True) else '000'} 0 5.1"]
            return contextlib.nullcontext(lambda: rows)
        with contextlib.ExitStack() as stack:
            folder = scans or Path(stack.enter_context(tempfile.TemporaryDirectory()))
            (folder / "build").mkdir(exist_ok=True)
            stack.enter_context(replaced(
                (score, "scorer", lambda *a: contextlib.nullcontext("name")), (score, "start_app", lambda *a: (next(begin, True), "private log")),
                (score, "peer", peer), (score, "time", clock()),
                (score.quiet, "wait_until_quiet", quiet_at), (scanners, "zap_scan", tool("zap", zap)),
                (scanners, "nuclei_scan", tool("nuclei", nuclei)), (scanners, "ch_scan", tool("ch", ch)), (score.runfiles, "read_scan", lambda raw: {"complete": True})))
            try:
                meta = score.run_scanners("A", folder / "build", folder, "n", with_ch=True, templates=folder, app_ran=app_ran)
            except (SystemExit, RuntimeError, TypeError) as exc:
                meta = f"{type(exc).__name__}: {exc}"
            return meta, limits, ran
    names = lambda meta, *skip: [(t["step"], t["ok"]) for t in meta["tries"] if t["step"] not in skip]  # noqa: E731
    meta, limits, ran = run()
    check("scanners: start at 30% idle, once each", limits == [30, 30] and ran == ["zap", "nuclei", "ch"], f"{meta} {limits} {ran}")
    meta, limits, ran = run(zap=(False,))
    check("scanners: only the broken one is repeated, at 60%", limits == [30, 60, 30] and ran == ["zap", "nuclei", "zap", "ch"], f"{limits} {ran}")
    meta, limits, ran = run(zap=(False, False), ch=(False, False))
    check("scanners: a broken one is repeated once and stops nothing", ran == ["zap", "nuclei", "zap", "ch", "ch"] and isinstance(meta, dict)
          and names(meta, "app") == [("zap", False), ("nuclei", True), ("zap", False), ("code_hardener", False), ("code_hardener", False)]
          and "private" not in json.dumps(meta["tries"]), str(meta))
    for how, word in ((3, "a non-zero exit"), ('{"cut', "a cut report")):
        meta, limits, ran = run(zap=(how,))
        check(f"scanners: {word} is repeated although there is a report", ran == ["zap", "nuclei", "zap", "ch"] and names(meta)[1] == ("zap", False), f"{ran} {meta}")
    meta, limits, ran = run(starts=(False, True))
    check("scanners: an app that ran before gets a second start at 60%", limits == [30, 60, 30] and ran[:2] == ["zap", "nuclei"], f"{limits} {ran}")
    meta, limits, ran = run(starts=(False, True), app_ran=False)
    check("scanners: an app that never ran does not", limits == [30, 30] and ran == ["ch"], f"{limits} {ran}")
    meta, limits, ran = run(starts=(False, True), zap=(False,))
    check("scanners: a failed start does not use up the repeat of a scanner", limits == [30, 60, 60, 30] and ran == ["zap", "nuclei", "zap", "ch"]
          and names(meta, "nuclei", "code_hardener") == [("app", False), ("app", True), ("zap", False), ("app", True), ("zap", True)], f"{limits} {ran}")
    meta, limits, ran = run(starts=(True, False), zap=(False,))
    check("scanners: nor does a failed start for that repeat", limits == [30, 60, 60, 30] and ran == ["zap", "nuclei", "zap", "ch"], f"{limits} {ran}")
    meta, limits, ran = run(starts=(False, False, True))
    check("scanners: two failed starts are the end", limits == [30, 60, 30] and ran == ["ch"], f"{limits} {ran}")
    meta, limits, ran = run(starts=(False, True, False), zap=(False,))
    check("scanners: also with a good one between them", limits == [30, 60, 60, 30] and ran == ["zap", "nuclei", "ch"], f"{limits} {ran}")
    meta, limits, ran = run(starts=(False,), zap=(False, False), nuclei=(False, False))
    check("scanners: three starts are enough for two tries of each", limits == [30, 60, 60, 30] and ran == ["zap", "nuclei"] * 2 + ["ch"], f"{limits} {ran}")
    meta, limits, ran = run(alive=(True, False))
    check("scanners: a scan of an app that stopped answering is repeated", ran == ["zap", "nuclei", "nuclei", "ch"] and isinstance(meta, dict)
          and names(meta, "app", "zap") == [("nuclei", False), ("nuclei", True), ("code_hardener", True)], f"{ran} {meta}")
    with tempfile.TemporaryDirectory() as tmp:
        run(alive=(True, False, False), scans=Path(tmp))
        got = score.scoring.scanner_scores(Path(tmp))
        check("scanners: an empty report of a dead app is no clean zero", got["nuclei"]["state"] == "failed" and got["nuclei"]["info"] is None
              and "stopped answering" in got["nuclei"]["reason"] and got["zap"]["state"] == "measured", str(got["nuclei"]))
    meta, limits, ran = run(nuclei=(False,), starts=(True, False))
    check("scanners: an app that started once has started", isinstance(meta, dict) and meta["app_started"] is True, str(meta))
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        first = run(nuclei=(False,), busy=(2,), scans=folder)
        again = run(busy=(1,), scans=folder)
        meta, limits, ran = run(scans=folder)
        check("scanners: after a busy host the owed repeat goes on where it stopped", "busy" in str(first[0]) and again[2] == [] and limits == [60, 30]
              and ran == ["nuclei", "ch"], f"{first} {again} {limits} {ran}")
        check("scanners: every try of every start is named", isinstance(meta, dict) and names(meta) == [
            ("app", True), ("zap", True), ("nuclei", False), ("app", True), ("nuclei", True), ("code_hardener", True)], str(meta))
        check("scanners: a finished set is not run again", run(scans=folder)[1:] == ([], []))
        with replaced((score.quiet, "wait_until_quiet", lambda **k: 70)):
            try:
                (folder / "build/app.py").write_text("changed")
                said = str(score.run_scanners("A", folder / "build", folder, "n", with_ch=False, templates=folder))
            except SystemExit as exc:
                said = f"refused: {exc}"
        check("scanners: new content in the same folder is refused, and the build is named", said.startswith("refused") and str(folder / "build") in said and "other content" in said, said[:200])
    with tempfile.TemporaryDirectory() as tmp:
        class Killed(BaseException):
            pass

        def kill(*_a):
            raise Killed
        for _ in range(3):
            (Path(tmp) / "build").mkdir(exist_ok=True)
            with replaced((scanners, "zap_scan", kill), (scanners, "nuclei_scan", kill)), contextlib.suppress(Killed), replaced(
                    (score, "scorer", lambda *a: contextlib.nullcontext("name")), (score, "start_app", lambda *a: (True, "")), (score, "peer", lambda *_a: contextlib.nullcontext(lambda: ["1.0 200 0 1.1"])),
                    (score.quiet, "wait_until_quiet", lambda **k: 70)):
                score.run_scanners("A", Path(tmp) / "build", Path(tmp), "n", with_ch=False, templates=Path(tmp))
        saved = Path(tmp) / "scanners.json"
        check("scanners: an interrupted try is used up and named", saved.exists() and names(json.loads(saved.read_text()), "app", "nuclei") == [("zap", False)] * 2
              and names(json.loads(saved.read_text()), "app", "zap") == [("nuclei", False)],
              saved.read_text() if saved.exists() else "nothing saved")


def scan_name():
    """A scan name that is no plain name ends the command before the app or a scanner is started."""
    def begun(*_a):
        sys.exit("begun")
    for name, want in (("../x", 2), ("build-1", "begun")):
        argv = ["score.py", "scanners", "--prd", "A", "--build", "b", "--scans", "s", "--templates", "t", "--name", name]
        with replaced((sys, "argv", argv), (score, "image_id", begun)), contextlib.redirect_stderr(io.StringIO()):
            try:
                how = score.main()
            except SystemExit as exc:
                how = exc.code
        check(f"scanners: --name {name} is {'refused at once' if want == 2 else 'taken'}", how == want, str(how))


def templates():
    """The templates must be the pinned release, file for file, before anything starts: the record names that release."""
    def begun(*_a, **_k):
        sys.exit("begun")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "templates"
        (folder / "http").mkdir(parents=True)
        (folder / "http/one.yaml").write_text("id: one\n")
        pinned = score.runfiles.digest(folder)
        scan = ["scanners", "--prd", "A", "--build", tmp, "--scans", tmp]
        record = ["record", "--prd", "prd-a", "--arm", "plain", "--run", "1", "--hidden", tmp, "--claims-done", "yes", "--run-dir", tmp]

        def run(args):
            with replaced((sys, "argv", ["score.py", *args, "--templates", str(folder)]), (score, "image_id", lambda *a: "i"), (score, "load_arm", lambda *a: {"image_id": "i"}),
                          (score, "run_scanners", begun), (score, "verify_seal", begun)):
                if hasattr(scanners, "NUCLEI_TEMPLATES_DIGEST"):
                    scanners.NUCLEI_TEMPLATES_DIGEST = pinned
                try:
                    return str(score.main())
                except (SystemExit, score.runfiles.BadRun) as exc:
                    return str(exc)
        for args in (scan, record):
            check(f"templates: the pinned ones are taken ({args[0]})", run(args) == "begun")
        for what, change in (("a changed file", lambda: (folder / "http/one.yaml").write_text("id: two\n")), ("one file more", lambda: (folder / "http/two.yaml").write_text("id: two\n")),
                             ("no folder", lambda: folder.rename(Path(tmp) / "away"))):
            change()
            for args in (scan, record):
                said = run(args)
                check(f"templates: {what} is refused before anything starts ({args[0]})", said != "begun" and str(folder.name) in said, said)


def record_exists():
    """A second record for the same run is refused before anything in the run's folder changes."""
    with tempfile.TemporaryDirectory() as tmp:
        scans = Path(tmp) / "scans"
        scans.mkdir()
        (scans / "verify-seal.txt").write_text("the first check\n")
        (Path(tmp) / "record.json").write_text("{}")
        argv = ["score.py", "record", "--prd", "prd-a", "--arm", "plain", "--run", "1", "--hidden", tmp, "--claims-done", "yes", "--run-dir", tmp, "--templates", tmp]
        with replaced((sys, "argv", argv), (score, "image_id", lambda *a: "i"), (score, "load_arm", lambda *a: {"image_id": "i"}),
                      (scanners, "require_templates", lambda *a: None), (score, "verify_seal", lambda *a: "a later check")):
            try:
                said = str(score.main())
            except (SystemExit, score.runfiles.BadRun) as exc:
                said = str(exc)
        check("record: a second one is refused", "never overwritten" in said, said)
        check("record: the seal check of the first one stays", (scans / "verify-seal.txt").read_text() == "the first check\n")


def other_series():
    """A build made with another image than the arm file names is refused: its record would name wrong versions."""
    arm = {"arm": "conductor", "image_id": "sha256:new"}
    for build, refused in (({"image_id": "sha256:new"}, False), ({"image_id": "sha256:old"}, True), ({}, True)):
        try:
            score.require_arm_image(build, arm)
            said = ""
        except SystemExit as exc:
            said = str(exc)
        check(f"record: a build with image {build.get('image_id')} is {'refused' if refused else 'accepted'}",
              ("its own series" in said) == refused, said)


def app_answers():
    """answers() asks /healthz until it says 200, for 30 seconds at most."""
    for codes, want in ((["000", "200"], True), (["000", "500"], False)):
        said, times = iter(codes), iter([0, 1, 2, 31, 32])
        with replaced((score, "docker", lambda *a, **k: subprocess.CompletedProcess(a, 0, next(said), "")),
                      (score, "time", type("Clock", (), {"monotonic": lambda: next(times), "sleep": lambda s: None}))):
            got = score.answers("name")
        check(f"app: {codes} within 30 s is {want}", got is want, str(got))
    given, time = {}, clock()
    with replaced((score, "docker", lambda *a, **k: given.update(k) or subprocess.CompletedProcess(a, 0, "000", "")), (score, "time", time)):
        score.answers("name")
    check("app: 30 seconds are 30 seconds", time.now == [30], str(time.now))
    check("app: a question to Docker itself has a time limit", (given.get("timeout") or 999) <= 60, str(given))


def live_run(app, length=30, cleanup=1, saved=None, peers=None):
    """run_scanners() with Docker and both scanners replaced, on a clock of its own; gives (meta, scores, scans run, Docker's calls).
    app(host, since) says how the app answers a question to that host: (HTTP code, exit status of curl, seconds it takes). since:
    seconds since the current scanner's program began, None before the first. cleanup: seconds from its end to the end of the
    call. saved: what scanners.json holds from an earlier start. peers: one word for each container that asks: "broken" does not
    start, "dies" stops asking once a scan has begun."""
    time, calls, ran, begun, asking, peers = clock(), [], [], [], [], iter(peers or ())

    def docker(*args, **_k):
        calls.append(args)
        said = ""
        if args[0] == "run":
            asking[:] = [time.now[0], next(peers, None), args[-1]]
            if asking[1] == "broken":
                raise RuntimeError("docker run failed, private text")
        elif args[0] == "logs":
            at, how, url = asking
            while True:
                scans = [b for b in begun if b <= at]
                code, status, takes = app(url.split("/")[2], at - scans[-1] if scans else None)
                if at + takes > time.now[0] or how == "dies" and scans and at > scans[-1] >= asking[0]:
                    break
                said += f"{at:.9f} {code} {status} {at + takes:.9f}\n"
                at += takes + 0.5
        elif "curl" in args:
            said = app(args[-1].split("/")[2], None)[0]
        return subprocess.CompletedProcess(args, 0, said, "")

    def scan(*args):
        ran.append(args[-1].name)
        args[-1].write_text('{"site": [{"alerts": []}]}' if "zap" in args[-1].name else "")
        time.sleep(0.1)
        begun.append(time.now[0])
        time.sleep(length)
        ended = time.now[0]
        time.sleep(cleanup)
        return {"exit": 0, "ran": [begun[-1], ended]}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "build").mkdir()
        if saved:
            for name, text in (("zap.json", '{"site": [{"alerts": []}]}'), ("nuclei.jsonl", "")):
                (folder / name).write_text(text)
            (folder / "scanners.json").write_text(json.dumps({"build_sha256": score.runfiles.digest(folder / "build"), **saved}))
        with replaced((score, "docker", docker), (score, "time", time), (scanners, "zap_scan", scan), (scanners, "nuclei_scan", scan),
                      (score, "remove_container", lambda name: calls.append(("rm", name))), (score, "scorer", lambda *a: contextlib.nullcontext("w310-app-x")),
                      (score.quiet, "wait_until_quiet", lambda **k: 70)):
            meta = score.run_scanners("A", folder / "build", folder, "n", with_ch=False, templates=folder)
        return meta, score.scoring.scanner_scores(folder), ran, calls


def app_on_the_network():
    """A live scanner has numbers only with saved answers to another container on its network before, during and after the scan."""
    both = ["zap.json", "nuclei.jsonl"]

    def refused(got, word):
        return all(got[t]["state"] == "failed" and got[t]["info"] is None and word in got[t]["reason"] for t in ("zap", "nuclei"))

    def measured(got):
        return all(got[t]["state"] == "measured" and got[t]["info"] == 0 for t in ("zap", "nuclei"))
    good = lambda *_a: ("200", 0, 0.02)  # noqa: E731
    meta, got, ran, calls = live_run(good)
    check("network: an app that answers throughout is measured, once", ran == both and measured(got), f"{ran} {got}")
    started = [c for c in calls if c[0] == "run"]
    check("network: another container asks, at the address the scanners use", started and all(
        c[-1] == "http://w310-app-x:8080/healthz" and c[c.index("--network") + 1] == score.SCORE_NETWORK for c in started), str(started))
    check("network: every container that asks is removed", [c[c.index("--name") + 1] for c in started] == [c[1] for c in calls if c[0] == "rm"], str(calls)[:300])
    limits = [scanners.ZAP_LIMIT, scanners.NUCLEI_LIMIT]
    lives = [int(c[c.index("sh") - 1]) for c in started]
    check("network: a container that asks removes itself, a little after its scan's own time limit", all("--rm" in c and c[c.index("--entrypoint") + 1] == "timeout" for c in started)
          and all(60 <= life - limit <= 300 for life, limit in zip(lives, limits, strict=True)), f"{lives} {limits}")
    wait = re.search(r'"-timeout", "(\d+)"', (Path(score.__file__).parent / "scanners.py").read_text()).group(1)
    check("network: a question waits as long as a request of Nuclei", all(f"-m {wait} " in " ".join(c) for c in started), str(started))
    kept = meta["zap"]["asked"]
    check("network: the questions are kept, only those of this scan", 60 < len(kept) < 75 and kept[-1] < meta["nuclei"]["asked"][0], f"{len(kept)} {kept[:2]}")
    for what, app in (("listens on loopback only", lambda host, _s: ("200", 0, 0.02) if host == "127.0.0.1:8080" else ("000", 7, 0.01)),
                      ("sends 200 and then hangs", lambda host, _s: ("200", 0 if host == "127.0.0.1:8080" else 28, 0.02 if host == "127.0.0.1:8080" else 5))):
        meta, got, ran, calls = live_run(app)
        check(f"network: an app that {what} is not scanned, and the reason is named", refused(got, "did not answer on the network") and not ran, f"{ran} {got}")
        check(f"network: an app that {what} has started all the same", meta["app_started"] is True, str(meta))
    meta, got, ran, calls = live_run(good, length=1.1)
    check("network: a scan of about a second has an answer inside", ran == both and measured(got), f"{ran} {got}")
    meta, got, ran, calls = live_run(good, length=0.1)
    check("network: a scan that ended before any answer gives no numbers", refused(got, "during the scan") and ran == both * 2, str(got))
    down = lambda first, last: lambda _host, s: ("000", 28, 5) if s is not None and first <= s < last else ("200", 0, 0.02)  # noqa: E731
    meta, got, ran, calls = live_run(down(10, 20))
    check("network: an app that hung and recovered gives no numbers, after one repeat", refused(got, "stopped answering") and ran == both * 2, f"{ran} {got}")
    for cleanup in (0, 1, 12, 40):
        meta, got, ran, calls = live_run(down(30, 35), cleanup=cleanup)
        check(f"network: a silence of 5 s after the scanner's exit costs nothing ({cleanup} s of cleanup)", ran == both and measured(got), f"{ran} {got}")
        meta, got, ran, calls = live_run(down(30, 42), cleanup=cleanup)
        check(f"network: one of 12 s does ({cleanup} s of cleanup)", ran == both * 2 and refused(got, "stopped answering"), f"{ran} {got}")
    for length in (30, 30.1, 30.2, 30.3, 30.4, 30.5):  # one question is still open when the scan ends, and the wait after it can end within the next
        meta, got, ran, calls = live_run(down(length - 0.52, length + 11), length=length, cleanup=0)
        check(f"network: a hang from the last moment on is the app's silence, not a missing question ({length} s)", refused(got, "stopped answering"), str(got))
    meta, got, ran, calls = live_run(lambda _host, s: ("200", 0, 0.02) if s is None or s < 25 else ("000", 7, 0.01))
    check("network: an app that is gone at the end gives no numbers", refused(got, "stopped answering") or refused(got, "did not answer"), str(got))
    meta, got, ran, calls = live_run(good, peers=["broken"] * 9)
    steps = [t["step"] for t in meta["tries"]]
    check("network: a container that cannot start uses up both tries, and the reason is named", refused(got, "could not be asked") and not ran
          and steps.count("zap") == steps.count("nuclei") == 2 and "private" not in json.dumps(meta), f"{steps} {got}")
    check("network: a container that this try did not start is not removed", not [c for c in calls if c[0] == "rm"], str(calls)[:300])
    meta, got, ran, calls = live_run(good, peers=["broken"])
    check("network: a container that starts at the second try gives numbers", measured(got) and ran == ["nuclei.jsonl", "zap.json"], f"{ran} {got}")
    meta, got, ran, calls = live_run(good, peers=["dies"] * 9)
    check("network: a container that stopped asking says nothing on the app", refused(got, "could not be asked") and ran == both * 2, f"{ran} {got}")
    old = {"app_started": True, "tries": [{"step": s, "idle_at_start": 70, "ok": True} for s in ("app", "zap", "nuclei")],
           **{t: {"exit": 0, "app_answered": True, "app_silent_at": []} for t in ("zap", "nuclei")}}
    for what, saved in (("without this proof", old), ("of another shape", {**old, "zap": ["old"], "nuclei": "old"})):
        meta, got, ran, calls = live_run(good, saved=saved)
        check(f"network: a saved try {what} is made once more", ran == both and measured(got), f"{ran} {got}")
        meta, got, ran, calls = live_run(good, saved={**saved, "tries": old["tries"] + old["tries"][1:]})
        check(f"network: but a try {what} never a third time, and it has no numbers", not ran and refused(got, "nothing shows"), f"{ran} {got}")
    for tries in (None, 5, [5], [{"step": "zap"}]):
        try:
            said = str(live_run(good, saved={**old, "tries": tries})[2])
        except SystemExit as exc:
            said = f"refused: {exc}"
        check(f"network: a list of tries that cannot be read is refused ({tries})", said.startswith("refused") and "older format" in said, said)


def real_questions():
    """The shell command that the asking container really gets, against a small server on this computer."""
    class App(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):  # noqa: N802 - the name that the library wants
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.flush()
            if self.path != "/stalls" or not over.wait(30):
                with contextlib.suppress(OSError):
                    self.wfile.write(b"ok")
    over, given = threading.Event(), []
    with replaced((score, "docker", lambda *a, **_k: given.append(a)), (score, "remove_container", lambda _name: None)), score.peer("name", 60):
        command = given[0][given[0].index("sh"):-1]
    server = ThreadingHTTPServer(("127.0.0.1", 0), App)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def ask(path, count, **more):
        shell = subprocess.Popen([*command, f"http://127.0.0.1:{server.server_port}{path}"], stdout=subprocess.PIPE, text=True, env={**os.environ, **more})
        end = threading.Timer(60, shell.kill)
        end.start()
        try:
            return [shell.stdout.readline().rstrip("\n") for _ in range(count)]
        finally:
            end.cancel()
            shell.kill()
            shell.wait()
            shell.stdout.close()
    try:
        lines = ask("/healthz", 4)
        asked = score.scoring.questions(lines)
        check("questions: a full answer is good", all(good for _began, good, _ended in asked), str(lines))
        pauses = [later[0] - before[2] for before, later in zip(asked, asked[1:])]
        check("questions: the next one comes half a second after an answer", 0.4 <= min(pauses) < 2, str(pauses))
        # Docker hands the proxy settings of its client to every container; nothing listens on port 9 here
        lines = ask("/healthz", 1, http_proxy="http://127.0.0.1:9", all_proxy="http://127.0.0.1:9", no_proxy="", NO_PROXY="")
        check("questions: a proxy in the environment is not used", score.scoring.questions(lines)[0][1], str(lines))
        lines = ask("/stalls", 1)
        [(began, good, ended)] = score.scoring.questions(lines)
        check("questions: 200 in the headers and then nothing is no good answer, after 5 seconds", " 200 28 " in lines[0] and not good and 4 < ended - began < 9, str(lines))
    finally:
        over.set()
        server.shutdown()
        server.server_close()


def moved_build():
    """Saved results belong to the content of a build, not to its place, and results of an older format are refused."""
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "build").mkdir()
        (Path(tmp) / "build/app.py").write_text("1")

        def again(build):
            try:
                with replaced((score, "scorer", lambda *a: contextlib.nullcontext("name")), (score, "start_app", lambda *a: (False, "")), (score.quiet, "wait_until_quiet", lambda **k: 70)):
                    return str(score.run_scanners("A", build, Path(tmp), "n", with_ch=False, templates=Path(tmp)))
            except SystemExit as exc:
                return f"refused: {exc}"
        again(Path(tmp) / "build")
        saved = Path(tmp) / "scanners.json"
        (Path(tmp) / "build").rename(Path(tmp) / "moved")
        said = again(Path(tmp) / "moved")
        check("scanners: a build that was only moved is accepted", not said.startswith("refused"), said[:200])
        saved.write_text(json.dumps({k: v for k, v in json.loads(saved.read_text()).items() if k != "build_sha256"}))
        for what, text in (("of an older format", saved.read_text()), ("that are no object", "[]")):
            saved.write_text(text)
            said = again(Path(tmp) / "moved")
            check(f"scanners: results {what} are refused", said.startswith("refused") and "older format" in said, said[:200])


def record():
    """write_record on an invented run: what it says of tries, checksums, the start of the app, and no private text."""
    import types
    build = {"image_id": score.load_arm("plain")["image_id"], "stopped_by_harness": False, "claude_exit_code": 0, "stream_result": {"subtype": "success"}, "started_at": "2000-01-01T00:00:00Z",
             "finished_at": "2000-01-01T00:01:00Z", "wall_clock_seconds": 60, "interventions": [], "tokens": None, "problems": ["no token count"]}
    a = types.SimpleNamespace(prd="fixture-prd", arm="plain", run=1, claims_done="yes", claims_quote="", interventions="[]", hidden=None)
    log = "password=hunter2 " + "sk-" + "ant-oat01-" + "x" * 30
    for started in (True, False):
        with tempfile.TemporaryDirectory() as tmp, replaced((score, "seal_info", lambda: {"manifest_tree_sha256": "a" * 64, "seal_commit": "abcdef1"})):
            run, tries = Path(tmp), [{"step": "app", "idle_at_start": 50, "ok": started}]
            (run / "scans").mkdir()
            (run / "scans/zap.log").write_text("x")
            (run / "build.json").write_text(json.dumps(build))
            try:
                made = json.loads(score.write_record(a, run, run / "scans", "OK: x", {"app_started": started, "app_start_detail": log, "app": {"detail": log}, "tries": tries}).read_text())
            except score.runfiles.BadRun as exc:
                made = {"error": str(exc)}
        check(f"record: written, without the app's log (started {started})", "error" not in made and "hunter2" not in json.dumps(made), str(made)[:200])
        check(f"record: completed only if the app started ({started})", made.get("completion", {}).get("completed") is started, str(made.get("completion")))
        check(f"record: names the tries and the raw files (started {started})", made.get("environment", {}).get("scanner_tries") == tries
              and list(made.get("raw_files", {})) == ["scans/zap.log"], str(made)[:200])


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


for case in (attempts, zero_score, killed_attempts, scanner_steps, scan_name, templates, record_exists, other_series, app_answers, app_on_the_network, real_questions, moved_build, record, beside_timeout, seal_commit):
    try:
        case()
    except Exception as exc:  # noqa: BLE001 - on older code a case may crash; that is a failure of the case
        check(f"{case.__name__}: no crash", False, f"{type(exc).__name__}: {exc}")
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
