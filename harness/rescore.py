#!/usr/bin/env python3
"""Re-compute every score in every run record from the sealed tests and the saved raw
scanner output (PLAN task 12). Called by scripts/rescore.sh.

    python3 harness/rescore.py --hidden DIR [--runs DIR] [--write]

The seal is verified first; on any non-zero exit nothing is scored. Each record's
`scores` block is then recomputed with harness/scoring.py, the same functions the
scorer used, and compared field by field. The token breakdown must add up to the
record's totals, and the record must match the schema. Exit 0 only if every record
reproduces.

--write upgrades a 1.0 record: it adds the token breakdown, counted from the run's
transcripts (which must give the totals already recorded), and scores a Code Hardener run
with an errored scanner by the current rule. It changes no other score; each change is
printed. On a 1.1 record it can only correct the token breakdown.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

try:
    import jsonschema
except ImportError:
    sys.exit("jsonschema is not installed: pip install jsonschema")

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
    return [] if type(a) is type(b) and a == b else [f"{path}: record {a!r} != recomputed {b!r}"]


def format_problems(record: dict) -> list[str]:
    """Where a record does not match the schema, or its lists contradict each other."""
    schema = json.loads((ROOT / "runs/schema/run-record.schema.json").read_text())
    problems = [f"schema: {error.json_path}: {error.message[:200]}"
                for error in jsonschema.Draft202012Validator(schema).iter_errors(record)]
    if not problems:
        ch = record["scores"]["code_hardener"]
        errored = sorted(n for n, s in ch["scanners"].items() if s["status"] == "errored")
        if ch["errored_scanners"] != errored:
            problems.append(f"errored_scanners is {ch['errored_scanners']}, but the entries say {errored}")
    return problems


def token_problems(record: dict, run_dir: Path) -> tuple[list[str], str]:
    """What is wrong with a record's token block, and what it was checked against."""
    toks = record["tokens"]
    saved = run_dir / "build.json"
    known = (json.loads(saved.read_text()).get("tokens") if saved.exists() else None) or {}
    logs = run_dir / "transcripts"
    counted = token_counter.count(logs) if logs.is_dir() else {}
    want = {*token_counter.FIELDS, "total", "by_agent", "by_phase", "source"}
    problems = [f"tokens.{k} is missing or not part of the format" for k in sorted(want ^ set(toks))]
    if toks.get("total") is None:
        problems += [f"tokens.{k} is set but the total is null" for k, v in toks.items()
                    if k != "source" and v is not None]
        if known.get("total") is not None or counted.get("replies"):
            problems.append("the record has no token total but the run was measured")
    else:
        problems += token_counter.breakdown_problems(toks)
        totals, split = (*token_counter.FIELDS, "total"), ("by_agent", "by_phase")
        # The transcripts settle the breakdown when they are there; build.json's was counted
        # from them, perhaps by an earlier version of the counter.
        for name, source, parts in (("build.json", known, totals if counted else (*totals, *split)),
                                    ("the transcripts", counted, (*totals, *split))):
            problems += [f"tokens.{part} differs from {name}" for part in parts
                         if part in source and diff(source[part], toks.get(part))]
    return problems, ("recounted from the transcripts" if counted else
                      "checked against build.json" if known else "checked only to add up")


def rewrite(record: dict, again: dict, run_dir: Path) -> dict:
    """The record under the current format: recomputed scores, and a token breakdown. Raises
    RuntimeError if anything the record says cannot be backed by what is saved with it."""
    gone = [s["raw_output_path"] for s in record["scores"].values()
            if s.get("raw_output_path") and not (run_dir / s["raw_output_path"]).exists()]
    if gone:
        raise RuntimeError(f"raw output the record was scored from is missing: {', '.join(gone)}")
    lost = [name for name, s in record["scores"].items() if s.get("ran") and not again[name].get("ran")]
    if lost:
        raise RuntimeError(f"a score the record has could not be recomputed: {', '.join(lost)}")
    # An upgrade adds fields and applies the Code Hardener rule for errored scanners. It never
    # changes a score the record has: saved output that was cut short would do exactly that.
    changed = []
    for name, old in record["scores"].items():
        new = again[name]
        if name == "code_hardener" and record["schema_version"] == "1.0":
            if not old.get("ran"):
                continue
            old, new = ({k: s.get(k) for k in scoring.SEVERITIES} for s in (old, new))
        changed += diff(old, new, name)
    if changed:
        raise RuntimeError("the saved output gives another score than the record's: " + "; ".join(changed))
    toks = record["tokens"]
    parts = {"by_agent": None, "by_phase": None}
    if toks.get("total") is not None:
        saved = run_dir / "build.json"
        known = (json.loads(saved.read_text()).get("tokens") if saved.exists() else None) or toks
        full = token_counter.with_breakdown(known, run_dir / "transcripts")
        parts = {k: full[k] for k in parts}
    new = {**record, "schema_version": "1.1", "scores": again,
           "tokens": {**{k: v for k, v in toks.items() if k != "source"}, **parts,
                      "source": toks["source"]}}
    problems = format_problems(new) or token_problems(new, run_dir)[0]
    if problems:
        raise RuntimeError("; ".join(problems))
    if "sk-ant-" in json.dumps(new):
        raise RuntimeError("the new record would hold an sk-ant- token shape")
    return new


def replace(path: Path, text: str) -> None:
    """Write text beside path and move it into place, so a failed write loses nothing."""
    fresh = path.with_name(path.name + ".new")
    with open(fresh, "w") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(fresh, path)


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
        problems = diff(record["scores"], again)
        if record["schema_version"] == "1.1":
            wrong, basis = token_problems(record, path.parent)
            problems += format_problems(record) + wrong
        else:
            problems.append(f"record format {record['schema_version']}, not 1.1 (--write upgrades 1.0)")
        if problems and a.write and record["schema_version"] not in ("1.0", "1.1"):
            problems.append("not rewritten: unknown record format")
        elif problems and a.write:
            try:
                new = rewrite(record, again, path.parent)
            except RuntimeError as exc:
                problems.append(f"not rewritten: {exc}")
            else:
                replace(path, json.dumps(new, indent=2) + "\n")
                print(f"WROTE {path.relative_to(a.runs)}")
                for p in problems:
                    print(f"  {p}")
                problems, basis = token_problems(new, path.parent)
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
                  f"(completion comes from build.json and is not recomputed), tokens {basis}{partial}")
    print(f"{len(records)} record(s), {bad} with a difference")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
