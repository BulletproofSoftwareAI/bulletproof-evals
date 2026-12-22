#!/usr/bin/env python3
"""Run the sealed tests that are reported beside the score, once per build, for both arms alike.

    python3 harness/beside.py --prd A --build DIR --scans DIR --hidden DIR

They are not asked for by the PRDs and change no score. Same container, separate user and quiet
rule as the scored tests. Writes beside.stdout.jsonl, beside.stderr.txt and beside.idle.json into
the scans directory; an attempt on a busy host is void and named beside.void-<k>.*, at most two are repeated."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import quiet  # noqa: E402
import score  # noqa: E402

# The sealed extra.py picks the tests; official.py gives the app its own user.
INSIDE = """
import sys
sys.path.insert(0, "/opt/w310")
import official
import common, test_extra
managed = official.launch.managed
def beside(prd, build, only, **_official):
    common.REGISTRY[:] = [case for case in common.REGISTRY if "-X" in case.criterion]
    common.__file__ = str(official.HIDDEN / "extra" / "common.py")
    return managed(prd, build, None)
official.launch.managed = beside
sys.exit(official.main())
"""


def run(letter: str, build: Path, scans: Path, hidden: Path, start: float) -> bool:
    with score.scorer(build, hidden, "beside") as name, quiet.Watch(start) as watch:
        try:
            res = score.docker("exec", "-e", f"TMPDIR={score.TMPDIR}", name, "python3", "-c", INSIDE, letter,
                               score.BUILD_PATH, check=False, timeout=3600)
        except subprocess.TimeoutExpired as exc:  # what was measured until then is kept; the rest has no row
            out, err = ((t or b"").decode(errors="replace") if not isinstance(t, str) else t for t in (exc.stdout, exc.stderr))
            res = subprocess.CompletedProcess([], "timeout", out, err + "\nw310 harness: stopped after 1 h\n")
    idle = watch.summary()
    label = f"void-{len(list(scans.glob('beside.void-*.idle.json'))) + 1}" if idle["void"] else None
    for suffix, text in (("stdout.jsonl", res.stdout), ("stderr.txt", res.stderr), ("idle.json", json.dumps(idle) + "\n")):
        (scans / ".".join(filter(None, ("beside", label, suffix)))).write_text(text)
    print(f"beside the score: exit {res.returncode}, median {idle['median']}% idle{', void' if label else ''}")
    return not label


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prd", required=True, choices=["A", "B", "C"])
    for name in ("build", "scans", "hidden"):
        ap.add_argument(f"--{name}", type=Path, required=True)
    a = ap.parse_args()
    print(score.verify_seal(a.hidden))
    a.scans.mkdir(parents=True, exist_ok=True)
    if (a.scans / "beside.stdout.jsonl").exists():
        sys.exit("already run: the tests beside the score run once per build")
    while len(list(a.scans.glob("beside.void-*.idle.json"))) <= quiet.MAX_REPEATS:
        if run(a.prd, a.build.resolve(), a.scans, a.hidden.resolve(), quiet.wait_until_quiet()):
            return 0
    sys.exit("not run: the host was too busy; waits for the operator")


if __name__ == "__main__":
    sys.exit(main())
