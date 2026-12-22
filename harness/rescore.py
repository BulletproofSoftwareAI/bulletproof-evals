#!/usr/bin/env python3
"""Re-compute every score in every run record from the sealed tests and the saved raw
scanner output (PLAN task 12). Called by scripts/rescore.sh.

    python3 harness/rescore.py --hidden DIR [--runs DIR] [--out NEW_DIR]

The seal is verified first; on any non-zero exit nothing is scored. Each record's
`scores` block is then recomputed with harness/scoring.py, the same functions the
scorer used, and compared field by field. Exit 0 only if every record reproduces.

--out scores finished runs again under the current rules: each run gets a new record in
NEW_DIR, from its saved raw output and transcripts, and its old record is left as it is.
A run gets none if it has no finish time, if its transcripts no longer give its recorded token
total, or if the new record would hold a login.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scoring  # noqa: E402
import tokens as token_counter  # noqa: E402
from w310 import PRD_LETTER, ROOT  # noqa: E402


def diff(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for key in sorted(set(a) | set(b)):
            out += diff(a.get(key, "<missing>"), b.get(key, "<missing>"), f"{path}.{key}")
        return out
    return [] if json.dumps(a) == json.dumps(b) else [f"{path}: record {a!r} != recomputed {b!r}"]


def score_again(path: Path, record: dict, scores: dict, out: Path) -> list[str]:
    """Write the run's new record under out; return why it could not be."""
    if not record["timing"]["finished_at"]:
        return ["the run has no finish time"]
    counted = token_counter.count(path.parent / "transcripts")
    if counted["total"] != record["tokens"]["total"]:
        return [f"the transcripts give {counted['total']} tokens, the record says {record['tokens']['total']}"]
    keep = [*token_counter.FIELDS, "total", "by_agent"]
    new = {**record, "schema_version": "1.1", "scores": scores,
           "tokens": {**{k: counted[k] for k in keep}, "source": token_counter.source(counted)}}
    text = json.dumps(new, indent=2) + "\n"
    if "sk-ant-" in text:  # names and descriptions come from files the builder wrote
        return ["the new record would hold an sk-ant- token shape"]
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "x") as handle:  # never over a record that is there
        handle.write(text)
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", type=Path, required=True)
    ap.add_argument("--runs", type=Path, default=ROOT / "runs")
    ap.add_argument("--out", type=Path)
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
        rel = path.relative_to(a.runs)
        # Nothing committed with a run may hold a login (build.py scrubs; this re-checks).
        # Only what is committed: record.json, build.json and scans/ (workspace/, transcripts/
        # and the stream log are git-ignored and may legitimately mention the string).
        committed = [path.parent / "record.json", path.parent / "build.json",
                     *(path.parent / "scans").rglob("*")]
        problems = [f"{f.relative_to(path.parent)}: holds an sk-ant- token shape"
                     for f in committed if f.is_file() and not f.is_symlink()
                     and b"sk-ant-" in f.read_bytes()]
        if not a.out:
            problems += diff(record["scores"], again)
        elif not problems:
            try:
                problems = score_again(path, record, again, a.out / rel)
            except (token_counter.BadTranscripts, OSError) as exc:  # the other runs still get theirs
                problems = [f"no new record: {type(exc).__name__}: {exc}"]
        if problems:
            bad += 1
            print(f"DIFF {rel}")
            for p in problems:
                print(f"  {p}")
        else:
            ht, cov = again["hidden_tests"], again["requirement_coverage"]
            ch = again["code_hardener"]
            partial = "" if ch["complete"] else (
                f"; Code Hardener {'PARTIAL' if ch['ran'] else 'NOT SCORED'}, errored: "
                f"{', '.join(ch['errored_scanners']) or 'none'}")
            partial += f"; {ch['note']}" if ch["note"] else ""
            print(f"{'NEW ' if a.out else 'OK  '} {rel}: hidden {ht['passed']}/{ht['total']}, coverage "
                  f"{cov['criteria_met']}/{cov['criteria_total']}, "
                  + ("scored again, tokens counted again (completion is the old record's)" if a.out else
                     "scanners reproduced (scores only: tokens and completion come from build.json "
                     "and are not recomputed)") + partial)
    print(f"{len(records)} record(s), {bad} with a difference")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
