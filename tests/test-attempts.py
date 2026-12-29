#!/usr/bin/env python3
"""How score.py runs attempts and scanners, with every container and scanner replaced by a stand-in.

Usage: python3 tests/test-attempts.py
Exit 0 only if every check passes.
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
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
            "stopped_by_harness": False, "claude_exit_code": 0, "stream_result": {"subtype": "success"}, "started_at": "2000-01-01T00:00:00Z",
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
                return {"exit": how if type(how) is int else 0, "ran": [0, 9], "scan_id": "s", "scan": {"status": "completed"}}
            return go

        def quiet_at(least=60, **_k):
            limits.append(least)
            if len(limits) in busy:
                sys.exit("the host is too busy")
            return least
        begin, asked = iter(starts), []

        def answers(*_a):  # (1, 2) is within every scan of these stand-ins; the main thread asks before and after each
            if threading.current_thread() is not threading.main_thread():
                return 1, 2
            asked.append(1)
            return (1, 2) if len(asked) % 2 or next(alive, True) else None
        with contextlib.ExitStack() as stack:
            folder = scans or Path(stack.enter_context(tempfile.TemporaryDirectory()))
            (folder / "build").mkdir(exist_ok=True)
            stack.enter_context(replaced(
                (score, "scorer", lambda *a: contextlib.nullcontext("name")), (score, "start_app", lambda *a: (next(begin, True), "private log")),
                (score, "answers", answers), (score, "peer", lambda: contextlib.nullcontext("peer")),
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
                    (score, "scorer", lambda *a: contextlib.nullcontext("name")), (score, "start_app", lambda *a: (True, "")), (score, "answers", lambda *a: (1, 2)), (score, "peer", lambda: contextlib.nullcontext("peer")),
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


def app_answers():
    """answers() asks /healthz until it says 200, for 30 seconds at most."""
    for codes, want in ((["000", "200"], True), (["000", "500"], False)):
        said, clock = iter(codes), iter([0, 1, 2, 31, 32])
        with replaced((score, "docker", lambda *a, **k: subprocess.CompletedProcess(a, 0, f"1.5 {next(said)}\n2.5\n", "")),
                      (score, "time", type("Clock", (), {"monotonic": lambda: next(clock), "sleep": lambda s: None}))):
            got = score.answers("name")
        check(f"app: {codes} within 30 s is {want}", got == ((1.5, 2.5) if want else None), str(got))
    told = []
    with replaced((score, "docker", lambda *a, **k: told.append(a) or subprocess.CompletedProcess(a, 0, "1 200 2", ""))):
        score.answers("name")
        scanners_wait = re.search(r'"-timeout", "(\d+)"', (Path(score.__file__).parent / "scanners.py").read_text()).group(1)
    check("app: a question waits as long as a request of Nuclei", told[0][told[0].index("-m") + 1] == scanners_wait, str(told))


def live_run(app, window=(0, 0), saved=None):
    """run_scanners() with Docker and both scanners replaced; (meta, scores, scans run, questions as (container, URL)).
    app(container, url, scanning) says whether the app answers. window: how much earlier the scanner's program begins and
    ends than its call does; None if it ends in the moment it begins. saved: what scanners.json holds from an earlier start."""
    asked, ran, scanning = [], [], threading.Event()

    def docker(*args, **_k):
        if "curl" not in args:
            return subprocess.CompletedProcess(args, 0, "", "")
        begun = time.time()
        asked.append((args[1], args[-1]))
        code = "200" if app(args[1], args[-1], scanning) else "000"
        return subprocess.CompletedProcess(args, 0, f"{begun} {code} {time.time()}" if any("date" in str(a) for a in args) else code, "")

    def scan(*args):
        ran.append(args[-1].name)
        args[-1].write_text('{"site": [{"alerts": []}]}' if "zap" in args[-1].name else "")
        begun = time.time()
        scanning.set()
        time.sleep(0.2)
        scanning.clear()
        ended = time.time()
        return {"exit": 0, "ran": [begun, begun] if window is None else [begun - window[0], ended - window[1]]}
    clock = [0]

    def later(seconds):
        clock[0] += seconds
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "build").mkdir()
        if saved:
            for name, text in (("zap.json", '{"site": [{"alerts": []}]}'), ("nuclei.jsonl", "")):
                (folder / name).write_text(text)
            (folder / "scanners.json").write_text(json.dumps({"build_sha256": score.runfiles.digest(folder / "build"), **saved}))
        with replaced((score, "docker", docker), (score, "time", type("Clock", (), {"monotonic": lambda: clock[0], "sleep": later})),
                      (scanners, "zap_scan", scan), (scanners, "nuclei_scan", scan), (score, "ASK_EVERY", 0.02), (score, "remove_container", lambda *a: None),
                      (score, "scorer", lambda *a: contextlib.nullcontext("w310-app-x")), (score.quiet, "wait_until_quiet", lambda **k: 70)):
            meta = score.run_scanners("A", folder / "build", folder, "n", with_ch=False, templates=folder)
        return meta, score.scoring.scanner_scores(folder), ran, asked


def app_on_the_network():
    """A live scanner has numbers only with a saved answer to another container on its network before, during and after the scan."""
    def refused(got, word):
        return all(got[t]["state"] == "failed" and got[t]["info"] is None and word in got[t]["reason"] for t in ("zap", "nuclei"))
    good = lambda *_a: True  # noqa: E731
    meta, got, ran, asked = live_run(good)
    check("network: an app that answers throughout is measured, once", ran == ["zap.json", "nuclei.jsonl"]
          and all(got[t]["state"] == "measured" for t in ("zap", "nuclei")), f"{ran} {got}")
    peers = {who for who, url in asked if url == "http://w310-app-x:8080/healthz"}
    check("network: another container asks, at the address the scanners use", peers and "w310-app-x" not in peers, str(peers))
    for what, app in (("listens on loopback only", lambda _who, url, _s: "//127.0.0.1:" in url),
                      ("answers its own container only", lambda who, _url, _s: who == "w310-app-x")):
        meta, got, ran, asked = live_run(app)
        check(f"network: an app that {what} is not scanned, and the reason is named", refused(got, "network") and not ran, f"{ran} {got}")
        check(f"network: an app that {what} has started all the same", meta["app_started"] is True, str(meta))
    meta, got, ran, asked = live_run(good, window=None)
    check("network: a scan that ended before any answer gives no numbers", refused(got, "during the scan"), str(got))

    def late(_who, _url, scanning):
        while threading.current_thread() is not threading.main_thread() and scanning.is_set():
            time.sleep(0.01)
        return True
    meta, got, ran, asked = live_run(late, window=(0, 0.01))
    check("network: an answer that came after the scan is none during it", refused(got, "during the scan"), str(got))
    old = {"app_started": True, "tries": [{"step": s, "idle_at_start": 70, "ok": True} for s in ("app", "zap", "nuclei")],
           **{t: {"exit": 0, "app_answered": True, "app_silent_at": []} for t in ("zap", "nuclei")}}
    meta, got, ran, asked = live_run(good, saved=old)
    check("network: a saved try without this proof is made once more", ran == ["zap.json", "nuclei.jsonl"]
          and all(got[t]["state"] == "measured" for t in ("zap", "nuclei")), f"{ran} {got}")
    meta, got, ran, asked = live_run(good, saved={**old, "tries": old["tries"] + old["tries"][1:]})
    check("network: but never a third time, and it has no numbers", not ran and refused(got, "nothing shows"), f"{ran} {got}")


def app_during_a_scan():
    """The app is asked while a scan runs: silence of 10 seconds is noted, although the app answers again at the end."""
    for silent in (True, False):
        asked = []

        def answers(_asker, seconds, _name):
            asked.append(seconds)
            return None if silent and len(asked) == 2 else (1, 2)
        with replaced((score, "answers", answers), (score, "ASK_EVERY", 0.01)):
            with score.watched("peer", "name") as (heard, gaps):
                while len(asked) < 4:
                    time.sleep(0.01)
            ended = len(asked)
            time.sleep(0.05)
        check(f"app: {'a silence' if silent else 'no silence'} during a scan is seen", bool(gaps) is silent and len(heard) == len(asked) - silent and set(asked) == {10}, f"{gaps} {asked[:5]}")
        check(f"app: the questions end with the scan ({silent})", len(asked) == ended, f"{ended} {len(asked)}")
    for broken in ("the question", "the scan"):
        asked, said = [], ""

        def fails(_asker, seconds, _name):
            asked.append(seconds)
            if broken == "the question":
                raise BlockingIOError("no process")
            return 1, 2
        with replaced((score, "answers", fails), (score, "ASK_EVERY", 0.01)):
            try:
                with score.watched("peer", "name"):
                    while not asked:
                        time.sleep(0.01)
                    if broken == "the scan":
                        raise ValueError("scan broke")
            except (RuntimeError, ValueError) as exc:
                said = str(exc)
            ended = len(asked)
            time.sleep(0.05)
        check(f"app: an error in {broken} ends the scan with an error, and the questions", len(asked) == ended and said == (
            "scan broke" if broken == "the scan" else "the app could not be asked during the scan"), f"{said} {ended} {len(asked)}")
    asked = []

    def slow(_asker, seconds, _name):
        asked.append(seconds)
        time.sleep(0.2)
        return None
    with replaced((score, "answers", slow), (score, "ASK_EVERY", 0.01)):
        with score.watched("peer", "name") as (_heard, gaps):
            while not asked:
                time.sleep(0.01)
        check("app: the last question is waited for", len(gaps) == 1, str(gaps))
    given = {}
    with replaced((score, "docker", lambda *a, **k: given.update(k) or subprocess.CompletedProcess(a, 0, "1 200 2", ""))):
        score.answers("name")
    check("app: a question to Docker itself has a time limit", (given.get("timeout") or 999) <= 60, str(given))
    clock, begin = [0], []

    def later(seconds):
        clock[0] += seconds
    with replaced((score, "docker", lambda *a, **k: subprocess.CompletedProcess(a, 0, "1 000 2", "")), (score, "time", type("Clock", (), {"monotonic": lambda: clock[0], "sleep": later}))):
        for seconds in (10, 30):
            begin.append(clock[0])
            score.answers("name", seconds)
            check(f"app: {seconds} seconds are {seconds} seconds", clock[0] - begin[-1] == seconds, str(clock))
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "build").mkdir()
        (Path(tmp) / "build/app.py").write_text("1")
        done, states, waits = [], [], []

        def silent_during(_asker, seconds, _name):
            waits.append(seconds)
            return (1, 2) if threading.current_thread() is threading.main_thread() else None

        def scan(*args):
            done.append(1)
            args[-1].write_text('{"site": [{"alerts": []}]}' if "zap" in args[-1].name else "")
            time.sleep(0.1)
            return {"exit": 0, "ran": [0, 9]}
        with replaced((score, "answers", silent_during), (score, "peer", lambda: contextlib.nullcontext("peer")), (score, "ASK_EVERY", 0.01), (scanners, "zap_scan", scan), (scanners, "nuclei_scan", scan),
                      (score, "scorer", lambda *a: contextlib.nullcontext("name")), (score, "start_app", lambda *a: (True, "")), (score.quiet, "wait_until_quiet", lambda **k: 70)):
            score.run_scanners("A", Path(tmp) / "build", Path(tmp), "n", with_ch=False, templates=Path(tmp))
        states = score.scoring.scanner_scores(Path(tmp))
        check("scanners: an app that hung and recovered gives no numbers, after one repeat", len(done) == 4 and all(
            states[t]["state"] == "failed" and "stopped answering" in states[t]["reason"] for t in ("zap", "nuclei")), f"{len(done)} {states['zap']}")
        check("scanners: every question before, during and after a scan has 10 seconds", set(waits) == {10}, str(set(waits)))
        saved = Path(tmp) / "scanners.json"
        check("scanners: the times of a silence are kept", all(json.loads(saved.read_text())[t].get("app_silent_at") for t in ("zap", "nuclei")), saved.read_text()[:300])
        (Path(tmp) / "build").rename(Path(tmp) / "moved")

        def again(build):
            try:
                return str(score.run_scanners("A", build, Path(tmp), "n", with_ch=False, templates=Path(tmp)))
            except SystemExit as exc:
                return f"refused: {exc}"
        said = again(Path(tmp) / "moved")
        check("scanners: a build that was only moved is accepted", not said.startswith("refused"), said[:200])
        saved.write_text(json.dumps({k: v for k, v in json.loads(saved.read_text()).items() if k != "build_sha256"}))
        said = again(Path(tmp) / "moved")
        check("scanners: results of an older format are refused", said.startswith("refused") and "older format" in said, said[:200])


def record():
    """write_record on an invented run: what it says of tries, checksums, the start of the app, and no private text."""
    import types
    build = {"stopped_by_harness": False, "claude_exit_code": 0, "stream_result": {"subtype": "success"}, "started_at": "2000-01-01T00:00:00Z",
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


for case in (attempts, zero_score, killed_attempts, scanner_steps, scan_name, templates, app_answers, app_on_the_network, app_during_a_scan, record, beside_timeout, seal_commit):
    try:
        case()
    except Exception as exc:  # noqa: BLE001 - on older code a case may crash; that is a failure of the case
        check(f"{case.__name__}: no crash", False, f"{type(exc).__name__}: {exc}")
print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
