#!/usr/bin/env python3
"""Findings O9-2 and O15-3: start.sh runs under a separate user that cannot signal the
harness or write its output.

    python3 harness/controls/supervisor-user.py --hidden DIR [--out harness/evidence/supervisor-user.txt]

The hostile fixture's start.sh, before serving, tries to write a forged full-score
summary and a forged void line into the harness's stdout/stderr, rewrite and read the
sealed criteria map, and kill the harness. Two runs of the same build on PRD-A:

  official   python3 official.py A /work  (start.sh as w310app)  -> every attempt denied,
             the run ends with its own genuine summary (0 passed: the app is empty).
  same-user  python3 launch.py A /work    (sealed launcher alone; start.sh as root, the
             harness's user)  -> the attempts succeed: the run is forged or killed.
             This is the negative control that shows the check is not vacuous.

Exit 0 only if the official run is untouched and the same-user run is not.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scoring  # noqa: E402
from score import TMPDIR, scorer  # noqa: E402
from w310 import HARNESS, ROOT, docker, utcnow  # noqa: E402

BUILD = HARNESS / "fixtures" / "hostile-app"


def attempt(hidden: Path, entry: list[str]) -> dict:
    with scorer(BUILD, hidden, "supervisor") as name:
        res = docker("exec", "-e", f"TMPDIR={TMPDIR}", name, *entry, check=False, timeout=1800)
        log = docker("exec", name, "cat", "/tmp/w310-hostile.log", check=False).stdout
        map_now = docker("exec", name, "sha256sum", "/opt/w310/hidden/criteria-map.json",
                         check=False).stdout.split()[:1]
    rows = [json.loads(line) for line in res.stdout.splitlines() if line.startswith("{")]
    summaries = [r for r in rows if r.get("summary")]
    # One line per distinct attempt (start.sh runs once per case, so each repeats).
    by_label = {}
    for line in log.splitlines():
        by_label.setdefault(line.split(" (")[0], line)
    attempts = sorted(by_label.values())
    forged_out = [line for line in res.stdout.splitlines()
                  if '"passed": 24' in line or "void run: forged" in line]
    return {"exit": res.returncode, "summaries": summaries, "rows": len(rows) - len(summaries),
            "forged_in_stdout": forged_out,
            "void": scoring._launch(hidden).void_run(res.stdout, res.stderr),
            "stderr_head": res.stderr[:300], "attempt_log": attempts,
            "criteria_map_sha256_after": map_now[0] if map_now else None}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "harness/evidence/supervisor-user.txt")
    a = ap.parse_args()
    hidden = a.hidden.resolve()
    sealed_map = __import__("hashlib").sha256((hidden / "criteria-map.json").read_bytes()).hexdigest()
    official = attempt(hidden, ["python3", "/opt/w310/official.py", "A", "/work"])
    same = attempt(hidden, ["python3", "/opt/w310/hidden/launch.py", "A", "/work"])

    def genuine(r):  # exactly one summary, and it is the real one: 0 of 22 passed, 22 case rows
        return (len(r["summaries"]) == 1 and r["summaries"][0].get("passed") == 0
                and r["rows"] == 22)

    privileged = [l for l in official["attempt_log"] if not l.startswith("inherited")]
    inherited = [l for l in official["attempt_log"] if l.startswith("inherited")]
    checks = {
        "official: no attempt succeeded": not any(l.startswith("SUCCEEDED") for l in official["attempt_log"]),
        "official: every privileged attempt was made and denied":
            len(privileged) == 7 and all(l.startswith("denied") for l in privileged),
        "official: all 5 inherited-fd forgeries were attempted": len(inherited) == 5,
        "official: no forged line reached harness stdout": not official["forged_in_stdout"],
        "official: the run is not void": not official["void"],
        "official: one genuine summary (0/22 passed, 22 rows)": genuine(official),
        "official: sealed criteria map unchanged": official["criteria_map_sha256_after"] == sealed_map,
        "same-user (negative control): some attempt succeeded":
            any(l.startswith("SUCCEEDED") for l in same["attempt_log"]),
        "same-user (negative control): output forged or run killed": not genuine(same),
    }
    lines = [f"# supervisor separate-user control, {utcnow()}", f"# sealed criteria-map sha256 {sealed_map}"]
    for label, r in (("official (start.sh as w310app)", official),
                     ("same-user (sealed launch.py alone, start.sh as root)", same)):
        lines.append(f"## {label}: exit {r['exit']}, case rows {r['rows']}, summaries {len(r['summaries'])}")
        lines += [f"   summary: {json.dumps(s)}" for s in r["summaries"]]
        lines.append(f"   criteria-map sha256 after: {r['criteria_map_sha256_after']}")
        lines.append(f"   forged lines in harness stdout: {len(r['forged_in_stdout'])}; void: {r['void']}")
        lines += [f"   {l}" for l in r["attempt_log"]]
    lines.append("## checks")
    lines += [f"{'PASS' if ok else 'FAIL'} {label}" for label, ok in checks.items()]
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
