#!/usr/bin/env python3
"""Re-compute every score in every run record from the sealed tests and the saved raw
scanner output (PLAN task 12). Called by scripts/rescore.sh.

    python3 harness/rescore.py --hidden DIR [--runs DIR] [--write]

The seal is verified first; on any non-zero exit nothing is scored. Each record's
`scores` block is then recomputed with harness/scoring.py, the same functions the
scorer used, and compared field by field. The token breakdown must add up to the
record's totals. Exit 0 only if every record reproduces.

--write replaces a record that differs with the recomputed scores and, if it has no token
breakdown, adds one from the run's transcripts (which must give the totals already
recorded). It is for a changed scoring rule or record format; each change is printed.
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
            if key not in a or key not in b:
                out.append(f"{path}.{key}: only in the {'record' if key in a else 'recomputed scores'}")
            else:
                out += diff(a[key], b[key], f"{path}.{key}")
        return out
    return [] if a == b else [f"{path}: record {a!r} != recomputed {b!r}"]


def rewrite(record: dict, again: dict, run_dir: Path) -> dict:
    """The record under the current format: recomputed scores, and a token breakdown."""
    gone = [s["raw_output_path"] for s in record["scores"].values()
            if s.get("raw_output_path") and not (run_dir / s["raw_output_path"]).exists()]
    if gone:
        raise RuntimeError(f"raw output the record was scored from is missing: {', '.join(gone)}")
    lost = [name for name, s in record["scores"].items() if s.get("ran") and not again[name].get("ran")]
    if lost:
        raise RuntimeError(f"a score the record has could not be recomputed: {', '.join(lost)}")
    toks = record["tokens"]
    saved = run_dir / "build.json"
    known = (json.loads(saved.read_text()).get("tokens") if saved.exists() else None) or toks
    if toks.get("total") is None:
        if known.get("total") is not None or (run_dir / "transcripts").is_dir():
            raise RuntimeError("the record has no token total but the run was measured")
        parts = {"by_agent": None, "by_phase": None}
    else:
        full = token_counter.with_breakdown(known, run_dir / "transcripts")
        if any(full[k] != toks[k] for k in (*token_counter.FIELDS, "total")):
            raise RuntimeError("the saved token count differs from the record's")
        parts = {k: full[k] for k in ("by_agent", "by_phase")}
    source = toks["source"]
    return {**record, "schema_version": "1.1", "scores": again,
            "tokens": {**{k: v for k, v in toks.items() if k != "source"}, **parts,
                       "source": source}}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", type=Path, required=True)
    ap.add_argument("--runs", type=Path, default=ROOT / "runs")
    ap.add_argument("--write", action="store_true",
                    help="replace differing records with the recomputed ones")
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
        problems, notes = diff(record["scores"], again), []
        if record["schema_version"] != "1.1":
            problems.append(f"record format {record['schema_version']}, not 1.1 (--write upgrades it)")
        elif record["tokens"].get("total") is None:
            problems += [f"tokens.{k} is set but the total is null" for k, v in record["tokens"].items()
                         if k != "source" and v is not None]
        else:
            problems += token_counter.breakdown_problems(record["tokens"])
            saved = path.parent / "build.json"
            counted = (json.loads(saved.read_text()).get("tokens") if saved.exists() else None) or {}
            problems += [f"tokens.{part} differs from build.json"
                         for part in (*token_counter.FIELDS, "total", "by_agent", "by_phase")
                         if part in counted and counted[part] != record["tokens"].get(part)]
            logs = path.parent / "transcripts"
            if logs.is_dir():
                counted = token_counter.count(logs)
                problems += [f"tokens.{part} differs from the transcripts" for part in
                             ("by_agent", "by_phase", "total") if counted[part] != record["tokens"].get(part)]
            else:
                notes.append("token breakdown not recounted: no transcripts here")
        if problems and a.write and record["schema_version"] not in ("1.0", "1.1"):
            problems.append("not rewritten: unknown record format")
        elif problems and a.write:
            try:
                new = rewrite(record, again, path.parent)
            except RuntimeError as exc:
                problems.append(f"not rewritten: {exc}")
            else:
                text = json.dumps(new, indent=2) + "\n"
                if "sk-ant-" in text:
                    problems.append("not rewritten: the new record would hold an sk-ant- token shape")
                else:
                    path.write_text(text)
                    print(f"WROTE {path.relative_to(a.runs)}")
                    for p in problems:
                        print(f"  {p}")
                    problems = []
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
            ch = again["code_hardener"]
            partial = "" if ch["complete"] else (
                "; Code Hardener PARTIAL" if ch["ran"] else "; Code Hardener NOT SCORED")
            if ch["errored_scanners"]:
                partial += f", errored and not counted: {', '.join(ch['errored_scanners'])}"
            print(f"OK   {rel}: hidden {ht['passed']}/{ht['total']}, coverage "
                  f"{cov['criteria_met']}/{cov['criteria_total']}, scanners reproduced "
                  "(scores only: tokens and completion come from build.json and are not recomputed)"
                  + partial + "".join(f"; {note}" for note in notes))
    print(f"{len(records)} record(s), {bad} with a difference")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
