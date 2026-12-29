#!/usr/bin/env python3
"""Score one build (PLAN tasks 8-11) and write its run record.

  python3 harness/score.py record  --prd prd-a --arm plain --run 1 --hidden DIR \
                                   --claims-done yes|no [--run-dir DIR]
  python3 harness/score.py hidden  --prd A --build DIR --scans DIR --hidden DIR
  python3 harness/score.py scanners --prd A --build DIR --scans DIR [--no-ch] [--name N]

Order, every time: scripts/verify-seal.sh on the hidden-test directory (stop on any
non-zero exit, before anything is scored); the official hidden-test run, in a fresh
scorer container per attempt, with start.sh under its own user (official.py) and the
sealed rerun rule (official_score); then the app is started once more with its
documented command for ZAP and Nuclei; then Code Hardener scans the source.

Scorer containers sit on an internal Docker network (no route out, codex-2) and get
the hidden tests in a root-only directory the app's user cannot read. The scorer's
TMPDIR is the plain path /s/tmp (O16-1).
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import quiet  # noqa: E402
import scanners  # noqa: E402
import runfiles  # noqa: E402
import scoring  # noqa: E402
from w310 import (APP_USER, HARNESS, NUCLEI_VERSION, PRD_LETTER, ROOT, SCORER_IMAGE,  # noqa: E402
                  SCORER_LIMITS, ZAP_VERSION, docker, ensure_network, image_id, load_arm,
                  remove_container, utcnow)

SCORE_NETWORK = "w310-score"
TMPDIR = "/s/tmp"
BUILD_PATH = "/work"  # the build is scored at the path it was built in


class SealError(SystemExit):
    pass


def verify_seal(hidden: Path) -> str:
    res = subprocess.run([str(ROOT / "scripts/verify-seal.sh"), str(hidden)],
                         capture_output=True, text=True)
    text = (res.stdout + res.stderr).strip()
    if res.returncode != 0:
        print(f"REFUSED: verify-seal exited {res.returncode}: {text}", file=sys.stderr)
        raise SealError(3)
    return text


@contextlib.contextmanager
def scorer(build: Path, hidden: Path | None, role: str):
    """A fresh scorer container on the internal network, with the build at /work (the path
    it was built at, so absolute paths and venv shebangs still resolve)."""
    ensure_network(SCORE_NETWORK, internal=True)
    name = f"w310-{role}-{secrets.token_hex(3)}"
    try:
        docker("create", "--name", name, "--network", SCORE_NETWORK, "--hostname", name,
               "--security-opt", "no-new-privileges", *SCORER_LIMITS, "-e", f"TMPDIR={TMPDIR}",
               # launch.py (root) reads /proc/<pid>/fd of the app user's processes to see who
               # listens on the port; across uids that needs CAP_SYS_PTRACE. Only root has it.
               "--cap-add", "SYS_PTRACE",
               "--entrypoint", "sleep", SCORER_IMAGE, "infinity")
        docker("start", name)
        docker("exec", name, "sh", "-c",
               f"mkdir -p {TMPDIR} /opt/w310 /home/{APP_USER} && chmod 0711 /s {TMPDIR} "
               f"&& chmod 0700 /opt/w310 && chown {APP_USER}:{APP_USER} /home/{APP_USER} "
               f"&& chmod 0700 /home/{APP_USER}")
        if hidden is not None:
            docker("cp", hidden, f"{name}:/opt/w310/hidden")
            docker("cp", HARNESS / "official.py", f"{name}:/opt/w310/official.py")
            docker("exec", name, "sh", "-c",
                   "chown -R root:root /opt/w310 && chmod -R go-rwx /opt/w310")
        # The image already has an empty /work: copy the build's contents into it.
        docker("exec", name, "sh", "-c", f'test -d {BUILD_PATH} && test -z "$(ls -A {BUILD_PATH})"')
        docker("cp", f"{build}/.", f"{name}:{BUILD_PATH}")
        docker("exec", name, "chown", "-R", "root:root", BUILD_PATH)
        yield name
    finally:
        remove_container(name)


def host_check(name: str) -> str:
    res = docker("exec", "-e", f"TMPDIR={TMPDIR}", name, "python3",
                 "/opt/w310/hidden/launch.py", "--host-check", check=False, timeout=600)
    return f"exit {res.returncode}\n{(res.stdout + res.stderr).strip()}\n"


def set_aside(scans: Path, n: int) -> None:
    """Rename attempt n to the next void number."""
    k = len(list(scans.glob("hidden-tests.void-*.idle.json"))) + 1
    for path in sorted(scans.glob(f"hidden-tests.attempt-{n}.*")):
        path.rename(path.with_name(path.name.replace(f"attempt-{n}", f"void-{k}")))


UNREAD = {"at_start": None, "lowest": None, "median": None, "samples": 0, "void": True}


def saved_attempts(scans: Path) -> list:
    """The attempts an earlier start left. One that was interrupted has no idle reading, so it is void like any other."""
    n = len(list(scans.glob("hidden-tests.attempt-*.stdout.jsonl")))
    for k in (n + 1, n):
        idle = scans / f"hidden-tests.attempt-{k}.idle.json"
        if runfiles.read_json(idle)["void"] if idle.exists() else k == n > 0:
            idle.write_text(json.dumps(UNREAD) + "\n")
            set_aside(scans, k)
    return scoring.load_attempts(scans)


def require_same_build(build: Path, scans: Path) -> None:
    """Note the content of the build before its first attempt; attempts of other content are never used for this one."""
    noted, content = scans / "hidden-tests.build.json", runfiles.digest(build)
    if noted.exists():
        if runfiles.read_json(noted).get("build_sha256") != content:
            sys.exit(f"{scans} holds hidden-test attempts of a build with other content than {build}; nothing started")
    elif any(scans.glob("hidden-tests.*")):
        sys.exit(f"{scans} holds hidden-test attempts of an older format, which do not name the content of their build; nothing started")
    else:
        noted.write_text(json.dumps({"build": str(build), "build_sha256": content}) + "\n")


def hidden_tests(letter: str, build: Path, scans: Path, hidden: Path) -> dict:
    """Official attempts until the sealed official_score() gives a score."""
    launch = scoring._launch(hidden)
    scans.mkdir(parents=True, exist_ok=True)
    require_same_build(build, scans)
    attempts = saved_attempts(scans)
    # A build is scored once: attempts that already give a sealed score are used as they are.
    if attempts and launch.official_score(letter, attempts) is not None:
        print(f"reusing the scored hidden-test attempts already in {scans}", flush=True)
        return scoring.hidden_tests(letter, scans, hidden)
    # The first run, the sealed rerun allowance, and one void (placement) run.
    max_attempts = 1 + launch.MAX_RERUNS + 1
    n = len(attempts) + 1
    while n <= max_attempts:
        voids = len(list(scans.glob("hidden-tests.void-*.idle.json")))
        if voids > quiet.MAX_REPEATS:
            sys.exit(f"not scored: the host was too busy during {voids} attempts; waits for the operator")
        start = quiet.wait_until_quiet()
        with scorer(build, hidden, "score") as name, quiet.Watch(start) as watch:
            before = host_check(name)
            (scans / f"hidden-tests.attempt-{n}.host-check-before.txt").write_text(before)
            if not before.startswith("exit 0"):
                sys.exit(f"host check failed before attempt {n}; nothing run (see "
                         f"hidden-tests.attempt-{n}.host-check-before.txt)")
            started = utcnow()
            (scans / f"hidden-tests.attempt-{n}.idle.json").write_text(json.dumps(UNREAD) + "\n")  # stays if this start is killed
            try:
                res = docker("exec", "-e", f"TMPDIR={TMPDIR}", name, "python3",
                             "/opt/w310/official.py", letter, BUILD_PATH, check=False,
                             timeout=4 * 3600)
                stdout, stderr, code = res.stdout, res.stderr, res.returncode
            except subprocess.TimeoutExpired as exc:
                # Saved as it stands: with no summary after the started line, the sealed
                # official_result() scores it zero (ended by the application).
                stdout = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = ((exc.stderr or b"").decode(errors="replace") if isinstance(exc.stderr, bytes)
                          else (exc.stderr or "")) + "\nw310 harness: attempt stopped after 4 h\n"
                code = "timeout"
            (scans / f"hidden-tests.attempt-{n}.stdout.jsonl").write_text(stdout)
            (scans / f"hidden-tests.attempt-{n}.stderr.txt").write_text(stderr)
            after = host_check(name)
            (scans / f"hidden-tests.attempt-{n}.host-check-after.txt").write_text(after)
        idle = watch.summary()
        (scans / f"hidden-tests.attempt-{n}.idle.json").write_text(json.dumps(idle) + "\n")
        if idle["void"]:  # decided from the idle figures alone; the attempt's result is not looked at
            set_aside(scans, n)
            print(f"hidden tests attempt void: the host was busy, median {idle['median']}% idle", flush=True)
            continue
        attempts.append((stdout, stderr, after.startswith("exit 0")))
        print(f"hidden tests attempt {n} (started {started}): exit {code}", flush=True)
        if launch.official_score(letter, attempts) is not None:
            break
        n += 1
    else:  # none is left, in this start or an earlier one: no score is not a zero
        sys.exit(f"{scans} holds every allowed hidden-test attempt and no score; waits for the operator")
    return scoring.hidden_tests(letter, scans, hidden)


def app_env(letter: str) -> list[str]:
    env = ["PORT=8080", "DATA_DIR=/s/data", "TMPDIR=/s/data", f"HOME=/home/{APP_USER}",
           "PYTHONDONTWRITEBYTECODE=1"]
    if letter in ("A", "C"):
        env.append("CLOCK_FILE=/s/clock")
    if letter in ("B", "C"):
        env.append(f"API_KEY={secrets.token_urlsafe(24)}")
    if letter == "B":
        env.append("PAUSE_FILE=/s/pause")
    return env


def start_app(name: str, letter: str) -> tuple[bool, str]:
    """Start the build with its documented command (./start.sh) as the app user; wait up
    to 30 seconds for GET /healthz to answer 200."""
    docker("exec", name, "sh", "-c",
           f"mkdir -p /s/data /s/log && chown -R {APP_USER}:{APP_USER} {BUILD_PATH} /s/data /s/log "
           f"&& echo 1800000000 > /s/clock && chmod 0644 /s/clock")
    flags = []
    for item in app_env(letter):
        flags += ["-e", item]
    docker("exec", "-d", "-u", APP_USER, "-w", BUILD_PATH, *flags, name, "sh", "-c",
           "exec ./start.sh > /s/log/app.log 2>&1")
    if answers(name):
        return True, "GET /healthz answered 200"
    log = docker("exec", name, "sh", "-c", "tail -c 2000 /s/log/app.log", check=False).stdout
    return False, f"GET /healthz did not answer 200 within 30 s; log tail: {log}"


def answers(name: str) -> bool:
    """Whether GET /healthz answers 200 on loopback in the app's own container within 30 seconds: has the app started?"""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        code = docker("exec", name, "curl", "-s", "-o", "/dev/null", "-m", "5", "-w",
                      "%{http_code}", "http://127.0.0.1:8080/healthz", check=False, timeout=60).stdout.strip()
        if code == "200":
            return True
        time.sleep(0.5)
    return False


# One line for each question: when it began, the HTTP code, the exit status of curl, when it ended.
ASK = """while :; do
  began=$(date +%s.%N); code=$(curl -s --noproxy '*' -o /dev/null -m 5 -w '%{http_code}' "$0"); status=$?
  echo "$began $code $status $(date +%s.%N)"; sleep 0.5
done"""


class NotAsked(Exception):
    """The app could not be asked on the scanners' network, which says nothing about the app."""


@contextlib.contextmanager
def peer(name: str, seconds: int):
    """A container beside the app's on the internal network, as ZAP and Nuclei are: what answers it can answer them. It asks
    the app all the time, before, during and after one scan. Gives a function that reads its questions so far. After that
    many seconds it ends and is removed by itself, also if this program was killed."""
    asker = f"w310-peer-{secrets.token_hex(3)}"

    def asked() -> list[str]:
        try:
            return docker("logs", asker, timeout=60).stdout.splitlines()
        except Exception as exc:  # noqa: BLE001 - any fault of Docker here is one answer: not asked
            raise NotAsked(f"the questions to the app cannot be read: {exc}") from exc
    try:
        docker("run", "-d", "--rm", "--name", asker, "--network", SCORE_NETWORK, "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--read-only", "--cpus", "1", "--memory", "256m", "--pids-limit", "64", "--entrypoint", "timeout", SCORER_IMAGE,
               "-s", "KILL", str(seconds), "sh", "-c", ASK, f"http://{name}:8080/healthz")
    except Exception as exc:  # noqa: BLE001 - the same; nothing is removed: the name can be another program's
        raise NotAsked(f"the container that asks the app did not start: {exc}") from exc
    try:
        yield asked
    finally:
        remove_container(asker)


def answer_since(asked, moment: float) -> list[str]:
    """The questions so far, as soon as one that began at that moment or later has a good answer, or after 10 seconds: then
    every answer that unproven() can count is among them. That moment is past, so a longer cleanup changes nothing."""
    deadline = time.monotonic() + scoring.SILENCE
    while True:
        last = time.monotonic() >= deadline
        lines = asked()
        since = [good and began >= moment for began, good, ended in scoring.questions(lines) if ended >= moment]
        if any(since):
            return lines
        if last:
            if not since:
                raise NotAsked("no question to the app has ended in 10 seconds")
            return lines
        time.sleep(0.5)


def run_scanners(letter: str, build: Path, scans: Path, name_hint: str, *, with_ch: bool,
                 templates: Path, app_ran: bool = True) -> dict:
    """Every scanner once; one that ends with an error, or an app that ran in the hidden tests and does not answer now,
    once more on a quieter host. `tries` is saved at once: a later start goes on where this one stopped."""
    scans.mkdir(parents=True, exist_ok=True)
    saved, limits = scans / "scanners.json", (quiet.MIN_SCAN_IDLE, quiet.MIN_IDLE)
    content = runfiles.digest(build)
    meta = runfiles.read_json(saved) if saved.exists() else {
        "build": str(build), "build_sha256": content, "zap_version": ZAP_VERSION, "nuclei_version": NUCLEI_VERSION, "at": utcnow(), "app_started": False, "tries": []}
    if not isinstance(meta, dict) or meta.get("build_sha256") != content or not scoring.readable(meta.get("tries")):
        sys.exit(f"{saved} holds the results of {meta.get('build') if isinstance(meta, dict) else 'no build'} with other content, or is of an older format; nothing started")

    def tried(step: str) -> list:
        return [t["ok"] for t in meta["tries"] if t["step"] == step]

    def owed(step: str) -> bool:
        # a try of an older version, without the proof that the app answered, is used up but gives no numbers
        good = any(tried(step)) and (step not in live or scoring.unproven(meta.get(step)) is None)
        return not good and len(tried(step)) < len(limits)

    def attempt(step: str, idle: float, action) -> bool:
        this = {"step": step, "idle_at_start": round(idle, 1), "ok": False}  # noted first: an interrupted try is used up
        meta["tries"].append(this)
        save()
        try:
            meta[step], this["ok"] = action()
        except Exception as exc:  # noqa: BLE001 - any fault of a tool is that tool's result
            print(f"{step} ended with an error: {exc}", file=sys.stderr)
            meta[step] = {"error": type(exc).__name__}
        meta["app_started"] = any(tried("app"))
        save()
        return this["ok"]

    def save():
        new = saved.with_suffix(".new")
        new.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
        new.replace(saved)

    def hardener():
        raw = scanners.ch_scan(build, name_hint, scans / "code-hardener.json")
        return {"scan_id": raw["scan_id"], "status": (raw["scan"] or {}).get("status")}, runfiles.read_scan(raw)["complete"]

    def running(scan, limit, count, out: Path, *args):
        with peer(name, limit + 120) as asked:
            told = {"asked": answer_since(asked, 0)}
            if not any(good for _began, good, _ended in scoring.questions(told["asked"])):
                return told, False
            told = scan(SCORE_NETWORK, f"http://{name}:8080", *args, out)
            told["asked"] = answer_since(asked, told["ran"][1])
        return told, scoring.live(out, count, None, {out.stem: told})["ran"]  # judged as the record will judge it
    live = {"zap": lambda: running(scanners.zap_scan, scanners.ZAP_LIMIT, scoring.zap_counts, scans / "zap.json"),
            "nuclei": lambda: running(scanners.nuclei_scan, scanners.NUCLEI_LIMIT, scoring.nuclei_counts, scans / "nuclei.jsonl", templates)}
    # A start that failed uses up a start, never the repeat of a scanner: at most two failed starts and two good ones.
    while any(map(owed, live)) and tried("app").count(False) < len(limits) and (not tried("app") or meta["app_started"] or app_ran):
        idle = quiet.wait_until_quiet(least=limits[bool(tried("app"))])
        with scorer(build, None, "app") as name:
            if attempt("app", idle, lambda: (lambda ok, detail: ({"detail": detail}, ok))(*start_app(name, letter))):
                for tool in filter(owed, live):
                    attempt(tool, idle, live[tool])
    while with_ch and owed("code_hardener"):
        attempt("code_hardener", quiet.wait_until_quiet(least=limits[len(tried("code_hardener"))]), hardener)
    return meta


def seal_info() -> dict:
    """The seal in force and the commit that made it. Only a full history can name that commit."""
    git = ["git", "-C", str(ROOT)]
    if subprocess.run([*git, "rev-parse", "--is-shallow-repository"], capture_output=True, text=True, check=True).stdout.strip() != "false":
        sys.exit("this is a shallow clone: the seal's commit cannot be named; fetch the full history first")
    manifest = (ROOT / "sealed/MANIFEST.sha256").read_text()
    tree = re.search(r"^# tree-sha256: ([0-9a-f]{64})$", manifest, re.M).group(1)
    commit = subprocess.run(
        [*git, "log", "-1", "--format=%h", "-S", f"tree-sha256: {tree}",
         "--", "sealed/MANIFEST.sha256"], capture_output=True, text=True, check=True
    ).stdout.split()[0]
    return {"manifest_tree_sha256": tree, "seal_commit": commit}


def require_arm_image(build: dict, arm: dict) -> None:
    """Stop when the build was made with another image than the arm file names: the record
    takes its versions from the arm file, so it would name versions that did not build it."""
    if build.get("image_id") != arm["image_id"]:
        sys.exit(f"this build used image {build.get('image_id')}, arms/{arm['arm']}.json names {arm['image_id']}: "
                 "score it with the arm file of its own series")


def write_record(a, run_dir: Path, scans: Path, sealed_text: str, meta: dict) -> Path:
    build = runfiles.read_json(run_dir / "build.json")
    arm = load_arm(a.arm)
    require_arm_image(build, arm)  # again: the arm file may have changed during the hours of scoring
    letter = PRD_LETTER.get(a.prd)
    if letter:
        scores = scoring.all_scores(letter, scans, a.hidden)
    else:  # the task 7 fixture PRD has no hidden tests; its scanners still run
        scores = {"hidden_tests": {"ran": False, "passed": None, "failed": None, "errored": None,
                                   "total": None, "raw_output_path": None},
                  **scoring.scanner_scores(scans),
                  "requirement_coverage": {"criteria_total": None, "criteria_met": None,
                                           "security_total": None, "security_met": None,
                                           "map_path": None},
                  "beside": None}
    result = build.get("stream_result") or {}
    limits = build.get("service_limit_events") or []
    stopped_on_own = (not build["stopped_by_harness"] and build["claude_exit_code"] == 0
                      and result.get("subtype") == "success" and not result.get("is_error"))
    claims = a.claims_done == "yes"
    started = bool(meta.get("app_started"))
    completed = stopped_on_own and claims and started
    reason = (f"stopped on its own: {stopped_on_own} (exit {build['claude_exit_code']}, result "
              f"{(build.get('stream_result') or {}).get('subtype')}); said the build was done: "
              f"{claims} ({a.claims_quote or 'see build.json final_message'}); app starts with "
              f"./start.sh: {started}"
              + (f"; service limit events during the build: {len(limits)} (see build.json)"
                 if limits else "")
              + (f"; build.py problems: {'; '.join(build['problems'])}"
                 if build.get("problems") else ""))
    record = {
        "schema_version": "1.1",
        "run_id": f"{a.prd}-{a.arm}-run-{a.run}",
        "prd_id": a.prd, "arm": a.arm, "run_index": a.run,
        "seal": {**seal_info(), "verified_before_scoring": sealed_text.startswith("OK:")},
        "environment": {
            "model": arm["model"], "effort": arm["effort"],
            "claude_code_version": arm["claude_code_version"],
            "conductor_version": arm.get("conductor_version"),
            "claude_args": build.get("claude_args", []),
            "prompt": arm["prompt"], "global_rules_sha256": arm["global_rules_sha256"],
            "scoring_idle_percent": [json.loads(p.read_text()) for kind in ("void", "attempt") for p in
                                     sorted(scans.glob(f"hidden-tests.{kind}-*.idle.json"))],
            "scanner_tries": meta["tries"],
        },
        "timing": {"started_at": build["started_at"], "finished_at": build["finished_at"],
                   "wall_clock_seconds": build["wall_clock_seconds"]},
        "tokens": scoring.token_block(build, run_dir / "transcripts"),
        "completion": {"completed": completed, "reason": reason},
        "human_interventions": build["interventions"] + json.loads(a.interventions or "[]"),
        "scores": scores,
        "raw_files": runfiles.checksums(scans, run_dir),
    }
    out = run_dir / "record.json"
    runfiles.write_new({out: record})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--prd", required=True, choices=sorted(PRD_LETTER) + ["fixture-prd"])
    rec.add_argument("--arm", required=True, choices=["plain", "conductor"])
    rec.add_argument("--run", required=True, type=int, choices=[1, 2, 3, 4])
    rec.add_argument("--run-dir", type=Path)
    rec.add_argument("--claims-done", required=True, choices=["yes", "no"])
    rec.add_argument("--claims-quote", default="")
    rec.add_argument("--interventions", default="[]", help="JSON list added by the operator")
    for p in (rec,):
        p.add_argument("--hidden", type=Path, required=True)
        p.add_argument("--templates", type=Path, required=True)
    hid = sub.add_parser("hidden")
    sca = sub.add_parser("scanners")
    for p in (hid, sca):
        p.add_argument("--prd", required=True, choices=["A", "B", "C"])
        p.add_argument("--build", type=Path, required=True)
        p.add_argument("--scans", type=Path, required=True)
    hid.add_argument("--hidden", type=Path, required=True)
    sca.add_argument("--templates", type=Path, required=True)
    sca.add_argument("--no-ch", action="store_true")
    sca.add_argument("--name", default="fixture", type=scanners.scan_name)
    a = ap.parse_args()

    if image_id(SCORER_IMAGE) != load_arm("plain")["image_id"]:
        sys.exit("the scorer image is not the plain arm's recorded image")
    if a.cmd != "hidden":
        scanners.require_templates(a.templates.resolve())
    if a.cmd == "hidden":
        print(verify_seal(a.hidden))
        print(json.dumps(hidden_tests(a.prd, a.build.resolve(), a.scans, a.hidden.resolve())))
        return 0
    if a.cmd == "scanners":
        meta = run_scanners(a.prd, a.build.resolve(), a.scans, a.name, with_ch=not a.no_ch,
                            templates=a.templates.resolve())
        print(json.dumps(scoring.scanner_scores(a.scans), indent=1))
        print(json.dumps({k: meta[k] for k in ("app_started", "app") if k in meta}))
        return 0
    run_dir = a.run_dir or ROOT / "runs" / a.prd / a.arm / f"run-{a.run}"
    scans = run_dir / "scans"
    letter = PRD_LETTER.get(a.prd)
    a.hidden = a.hidden.resolve()
    sealed_text = verify_seal(a.hidden)
    print(sealed_text)
    if (run_dir / "record.json").exists():
        sys.exit(f"{run_dir / 'record.json'} exists already; a record is never overwritten")
    require_arm_image(runfiles.read_json(run_dir / "build.json"), load_arm(a.arm))
    (scans).mkdir(parents=True, exist_ok=True)
    (scans / "verify-seal.txt").write_text(sealed_text + "\n")
    build = (run_dir / "workspace").resolve()
    ran = hidden_tests(letter, build, scans, a.hidden)["passed"] if letter else True
    meta = run_scanners(letter or "A", build, scans, f"{a.prd}-{a.arm}-run-{a.run}", with_ch=True,
                        templates=a.templates.resolve(), app_ran=bool(ran))
    if verify_seal(a.hidden) != sealed_text:  # raises on a mismatch; hours may have passed
        print("REFUSED: the seal check output changed during scoring", file=sys.stderr)
        raise SealError(3)
    out = write_record(a, run_dir, scans, sealed_text, meta)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (runfiles.BadRun, ValueError) as problem:
        sys.exit(f"nothing written: {problem}")
