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
import scanners  # noqa: E402
import scoring  # noqa: E402
import tokens as token_counter  # noqa: E402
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


def hidden_tests(letter: str, build: Path, scans: Path, hidden: Path) -> dict:
    """Official attempts until the sealed official_score() gives a score."""
    launch = scoring._launch(hidden)
    scans.mkdir(parents=True, exist_ok=True)
    if any(scans.glob("hidden-tests.attempt-*.stdout.jsonl")):  # an attempt actually ran
        # A build is scored once. If the saved attempts already give a sealed score (a
        # later step failed), reuse them; never add attempts to an earlier run's set.
        if launch.official_score(letter, scoring.load_attempts(scans)) is not None:
            print(f"reusing the scored hidden-test attempts already in {scans}", flush=True)
            return scoring.hidden_tests(letter, scans, hidden)
        sys.exit(f"{scans} holds hidden-test attempts with no score; a build is scored once")
    # The first run, the sealed rerun allowance, and one void (placement) run.
    max_attempts = 1 + launch.MAX_RERUNS + 1
    attempts = []
    for n in range(1, max_attempts + 1):
        with scorer(build, hidden, "score") as name:
            before = host_check(name)
            (scans / f"hidden-tests.attempt-{n}.host-check-before.txt").write_text(before)
            if not before.startswith("exit 0"):
                sys.exit(f"host check failed before attempt {n}; nothing run (see "
                         f"hidden-tests.attempt-{n}.host-check-before.txt)")
            started = utcnow()
            try:
                res = docker("exec", "-e", f"TMPDIR={TMPDIR}", name, "python3",
                             "/opt/w310/official.py", letter, BUILD_PATH, check=False,
                             timeout=4 * 3600)
                stdout, stderr, code = res.stdout, res.stderr, res.returncode
            except subprocess.TimeoutExpired as exc:
                # Saved as it stands: with no summary after the started line, the sealed
                # official_result() scores it zero (ended by the application).
                stdout = (exc.stdout or b"").decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = ((exc.stderr or b"").decode() if isinstance(exc.stderr, bytes)
                          else (exc.stderr or "")) + "\nw310 harness: attempt stopped after 4 h\n"
                code = "timeout"
            (scans / f"hidden-tests.attempt-{n}.stdout.jsonl").write_text(stdout)
            (scans / f"hidden-tests.attempt-{n}.stderr.txt").write_text(stderr)
            after = host_check(name)
            (scans / f"hidden-tests.attempt-{n}.host-check-after.txt").write_text(after)
        attempts.append((stdout, stderr, after.startswith("exit 0")))
        print(f"hidden tests attempt {n} (started {started}): exit {code}", flush=True)
        if launch.official_score(letter, attempts) is not None:
            break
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
    deadline = time.monotonic() + 30
    code = ""
    while time.monotonic() < deadline:
        code = docker("exec", name, "curl", "-s", "-o", "/dev/null", "-m", "2", "-w",
                      "%{http_code}", "http://127.0.0.1:8080/healthz", check=False).stdout.strip()
        if code == "200":
            return True, "GET /healthz answered 200"
        time.sleep(0.5)
    log = docker("exec", name, "sh", "-c", "tail -c 2000 /s/log/app.log", check=False).stdout
    return False, f"GET /healthz last answered {code or 'nothing'} within 30 s; log tail: {log}"


def run_scanners(letter: str, build: Path, scans: Path, name_hint: str, *, with_ch: bool,
                 templates: Path) -> dict:
    scans.mkdir(parents=True, exist_ok=True)
    meta = {"zap_version": ZAP_VERSION, "nuclei_version": NUCLEI_VERSION, "at": utcnow()}
    with scorer(build, None, "app") as name:
        started, detail = start_app(name, letter)
        meta.update(app_started=started, app_start_detail=detail)
        if started:
            target = f"http://{name}:8080"
            meta["zap"] = scanners.zap_scan(SCORE_NETWORK, target, scans / "zap.json")
            meta["nuclei"] = scanners.nuclei_scan(SCORE_NETWORK, target, templates,
                                                  scans / "nuclei.jsonl")
    if with_ch:
        raw = scanners.ch_scan(build, name_hint, scans / "code-hardener.json")
        meta["code_hardener"] = {"scan_id": raw["scan_id"], "status": (raw["scan"] or {}).get("status")}
    (scans / "scanners.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return meta


def token_block(saved: dict, transcripts: Path) -> tuple[dict, str]:
    """The run's token counts with their breakdowns, and where they come from. If the
    transcripts could not be counted when the run was built, all null: the scores do not
    depend on them. A count that was made and cannot be made again is an error."""
    try:
        if saved.get("total") is None and (transcripts.is_symlink() or transcripts.exists()):  # not counted then; countable now?
            saved = {}
            toks = token_counter.count(transcripts)
        else:
            toks = token_counter.with_breakdown(saved, transcripts)
        if not toks["replies"]:
            raise RuntimeError("no assistant replies in the transcripts")
    except (OSError, RuntimeError) as exc:
        if saved.get("total"):
            raise
        source = token_counter.scrubbed(f"not measured: {exc}")[:300]
        print(f"PROBLEM: tokens {source}", file=sys.stderr)
        return dict.fromkeys((*token_counter.FIELDS, "total", "by_agent", "by_phase", "by_model")), source
    return toks, (f"harness/tokens.py over every session transcript (main + {toks['subagent_files']} "
                  f"subagent files), {toks['replies']} replies deduplicated by message id")


def seal_info() -> dict:
    manifest = (ROOT / "sealed/MANIFEST.sha256").read_text()
    tree = re.search(r"^# tree-sha256: ([0-9a-f]{64})$", manifest, re.M).group(1)
    commit = subprocess.run(
        ["git", "-C", str(ROOT), "log", "--reverse", "--format=%h", "-S", f"tree-sha256: {tree}",
         "--", "sealed/MANIFEST.sha256"], capture_output=True, text=True, check=True
    ).stdout.split()[0]
    return {"manifest_tree_sha256": tree, "seal_commit": commit}


def write_record(a, run_dir: Path, scans: Path, sealed_text: str, meta: dict) -> Path:
    build = json.loads((run_dir / "build.json").read_text())
    arm = load_arm(a.arm)
    letter = PRD_LETTER.get(a.prd)
    if letter:
        scores = scoring.all_scores(letter, scans, a.hidden)
    else:  # the task 7 fixture PRD has no hidden tests; its scanners still run
        scores = {"hidden_tests": {"ran": False, "passed": None, "failed": None, "errored": None,
                                   "total": None, "raw_output_path": None},
                  **scoring.scanner_scores(scans),
                  "requirement_coverage": {"criteria_total": None, "criteria_met": None,
                                           "map_path": None}}
    toks, source = token_block(build["tokens"], run_dir / "transcripts")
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
              f"./start.sh: {started} ({meta.get('app_start_detail')})"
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
            "prompt": arm["prompt"], "global_rules_sha256": arm["global_rules_sha256"],
        },
        "timing": {"started_at": build["started_at"], "finished_at": build["finished_at"],
                   "wall_clock_seconds": build["wall_clock_seconds"]},
        "tokens": {k: toks[k] for k in ("input", "output", "cache_read", "cache_creation", "total",
                                        "by_agent", "by_phase")}
        | {"source": source},
        "completion": {"completed": completed, "reason": reason},
        "human_interventions": build["interventions"] + json.loads(a.interventions or "[]"),
        "scores": scores,
    }
    out = run_dir / "record.json"
    out.write_text(json.dumps(record, indent=2) + "\n")
    tok = {k: toks[k] for k in toks if k != "by_model"} | {"by_model": toks["by_model"],
                                                            "stream_result": build.get("stream_result")}
    (scans / "tokens.json").write_text(json.dumps(tok, indent=2, sort_keys=True) + "\n")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    rec = sub.add_parser("record")
    rec.add_argument("--prd", required=True, choices=sorted(PRD_LETTER) + ["fixture-prd"])
    rec.add_argument("--arm", required=True, choices=["plain", "conductor"])
    rec.add_argument("--run", required=True, type=int, choices=[1, 2])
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
    sca.add_argument("--name", default="fixture")
    a = ap.parse_args()

    if image_id(SCORER_IMAGE) != load_arm("plain")["image_id"]:
        sys.exit("the scorer image is not the plain arm's recorded image")
    if a.cmd == "hidden":
        print(verify_seal(a.hidden))
        print(json.dumps(hidden_tests(a.prd, a.build.resolve(), a.scans, a.hidden.resolve())))
        return 0
    if a.cmd == "scanners":
        meta = run_scanners(a.prd, a.build.resolve(), a.scans, a.name, with_ch=not a.no_ch,
                            templates=a.templates.resolve())
        print(json.dumps(scoring.scanner_scores(a.scans), indent=1))
        print(json.dumps({k: meta[k] for k in ("app_started", "app_start_detail")}))
        return 0
    run_dir = a.run_dir or ROOT / "runs" / a.prd / a.arm / f"run-{a.run}"
    scans = run_dir / "scans"
    letter = PRD_LETTER.get(a.prd)
    a.hidden = a.hidden.resolve()
    sealed_text = verify_seal(a.hidden)
    print(sealed_text)
    (scans).mkdir(parents=True, exist_ok=True)
    (scans / "verify-seal.txt").write_text(sealed_text + "\n")
    build = (run_dir / "workspace").resolve()
    if letter:
        hidden_tests(letter, build, scans, a.hidden)
    meta = run_scanners(letter or "A", build, scans, f"{a.prd}-{a.arm}-run-{a.run}", with_ch=True,
                        templates=a.templates.resolve())
    if verify_seal(a.hidden) != sealed_text:  # raises on a mismatch; hours may have passed
        print("REFUSED: the seal check output changed during scoring", file=sys.stderr)
        raise SealError(3)
    out = write_record(a, run_dir, scans, sealed_text, meta)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
