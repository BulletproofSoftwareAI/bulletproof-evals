#!/usr/bin/env python3
"""Re-compute every score in every run record from the sealed tests and the saved raw
scanner output (PLAN task 12). Called by scripts/rescore.sh.

    python3 harness/rescore.py --hidden DIR [--runs DIR]

The seal is verified first; on any non-zero exit nothing is scored. Each record's
`scores` block is then recomputed with harness/scoring.py, the same functions the
scorer used, and compared field by field. Exit 0 only if every record reproduces.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scoring  # noqa: E402
from w310 import PRD_LETTER, ROOT  # noqa: E402


def diff(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for key in sorted(set(a) | set(b)):
            out += diff(a.get(key), b.get(key), f"{path}.{key}")
        return out
    return [] if a == b else [f"{path}: record {a!r} != recomputed {b!r}"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", type=Path, required=True)
    ap.add_argument("--runs", type=Path, default=ROOT / "runs")
    a = ap.parse_args()
    seal = subprocess.run([str(ROOT / "scripts/verify-seal.sh"), str(a.hidden)],
                          capture_output=True, text=True)
    print((seal.stdout + seal.stderr).strip())
    if seal.returncode != 0:
        print(f"REFUSED: verify-seal exited {seal.returncode}; nothing was scored")
        return 3
    records = sorted(a.runs.glob("*/*/run-*/record.json"))
    if not records:
        print(f"no run records under {a.runs}")
        return 1
    bad = 0
    for path in records:
        record = json.loads(path.read_text())
        if record["prd_id"] not in PRD_LETTER:  # the task 7 fixture PRD: scanners only
            again = {**record["scores"], **scoring.scanner_scores(path.parent / "scans")}
        else:
            again = scoring.all_scores(PRD_LETTER[record["prd_id"]], path.parent / "scans",
                                       a.hidden.resolve())
        problems = diff(record["scores"], again)
        # Nothing committed with a run may hold a login (build.py scrubs; this re-checks).
        # Only what is committed: record.json, build.json and scans/ (workspace/, transcripts/
        # and the stream log are git-ignored and may legitimately mention the string).
        committed = [path.parent / "record.json", path.parent / "build.json",
                     *(path.parent / "scans").rglob("*")]
        problems += [f"{f.relative_to(path.parent)}: holds an sk-ant- token shape"
                     for f in committed if f.is_file() and not f.is_symlink()
                     and b"sk-ant-" in f.read_bytes()]
        rel = path.relative_to(a.runs)
        if problems:
            bad += 1
            print(f"DIFF {rel}")
            for p in problems:
                print(f"  {p}")
        else:
            ht, cov = again["hidden_tests"], again["requirement_coverage"]
            print(f"OK   {rel}: FUNCTION {cov['criteria_met']}/{cov['criteria_total']} "
                  f"(tests {ht['passed']}/{ht['total']}), SECURITY "
                  f"{cov['security_met']}/{cov['security_total']}, scanners reproduced "
                  "(scores only: tokens and completion come from build.json and are not recomputed)")
    print(f"{len(records)} record(s), {bad} with a difference")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
