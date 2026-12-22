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
import tempfile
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
        asked = [s["status"] for s in ch["scanners"].values() if s["requested"]]
        if ch["ran"]:
            if not asked:
                problems.append("ran is true, but no scanner was requested")
            problems += [f"ran is true, but {n} was skipped: {s['reason']}" for n, s in ch["scanners"].items()
                         if s["requested"] and s["status"] == "skipped"
                         and not set(s["reason"].split(", ")) <= scoring.CH_ALLOWED_SKIPS]
            problems += [f"{sev} is {ch[sev]}, but the scanners add up to {total}" for sev in scoring.SEVERITIES
                         if (total := sum(s[sev] or 0 for s in ch["scanners"].values())) != ch[sev]]
        if ch["ran"] and errored and "success" not in asked:
            problems.append("ran is true, but no requested scanner succeeded")
        if ch["errored_scanners"] != errored:
            problems.append(f"errored_scanners is {ch['errored_scanners']}, but the entries say {errored}")
    return problems


def _json(path: Path) -> dict:
    return json.loads(path.read_text()) if path.is_file() else {}


def token_evidence(run_dir: Path) -> tuple[list[tuple[str, dict]], str | None]:
    """Every count saved with a run, the strongest first: the transcripts counted again,
    then what was counted from them when the run was built and scored. Then why the
    transcripts could not be counted, if they are there and could not."""
    logs, again, unread = run_dir / "transcripts", {}, None
    if logs.is_dir():
        try:
            again = token_counter.count(logs)
        except (OSError, RuntimeError) as exc:
            unread = str(exc)
    found = [("the transcripts", again),
             ("build.json", _json(run_dir / "build.json").get("tokens") or {}),
             ("scans/tokens.json", _json(run_dir / "scans/tokens.json"))]
    return [(name, count) for name, count in found
            if count.get("replies") or count.get("total") is not None], unread


def split_evidence(evidence: list[tuple[str, dict]]) -> dict | None:
    return next((count for _name, count in evidence if "by_agent" in count and "by_phase" in count), None)


def token_problems(record: dict, run_dir: Path) -> tuple[list[str], str]:
    """What is wrong with a record's token block, and what it was checked against."""
    toks = record["tokens"]
    evidence, unread = token_evidence(run_dir)
    if toks.get("total") is None:
        return (["the record has no token total but the run was measured"] if evidence else []), "not measured"
    problems = token_counter.breakdown_problems(toks)
    if unread:
        problems.append(f"the transcripts cannot be counted: {unread}")
    settles = split_evidence(evidence)
    for name, count in evidence:
        # The strongest evidence that has a breakdown settles it; a weaker one was counted from
        # the same transcripts, perhaps by an earlier version of the counter. All give the totals.
        parts = (*token_counter.FIELDS, "total", *(("by_agent", "by_phase") if count is settles else ()))
        problems += [f"tokens.{part} differs from {name}" for part in parts
                     if part in count and diff(count[part], toks.get(part))]
        replies = sum(row["replies"] for row in toks["by_agent"]) if not problems else None
        if replies is not None and count.get("replies", replies) != replies:
            problems.append(f"the breakdown has {replies} replies, {name} {count['replies']}")
    return problems, f"checked against {evidence[0][0]}" if evidence else "checked only to add up"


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
            changed += diff(*({k: s.get(k) for k in ("tool_version", "raw_output_path")} for s in (old, new)), name)
            if not old.get("ran"):
                # Only the rule for errored scanners can turn an old "did not run" into a score.
                if new["ran"] and not any(s["requested"] and s["status"] == "errored"
                                          for s in again[name]["scanners"].values()):
                    changed.append("code_hardener: did not run by the record, and no requested scanner errored")
                continue
            old, new = ({k: s.get(k) for k in scoring.SEVERITIES} for s in (old, new))
        changed += diff(old, new, name)
    if changed:
        raise RuntimeError("the saved output gives another score than the record's: " + "; ".join(changed))
    toks = record["tokens"]
    parts = {"by_agent": None, "by_phase": None}
    if toks.get("total") is not None:
        evidence, _unread = token_evidence(run_dir)
        if record["schema_version"] == "1.0" and (not evidence or set(parts) & set(toks)):
            raise RuntimeError("a 1.0 record has no breakdown of its own, and needs a saved count to get one")
        full = token_counter.with_breakdown(split_evidence(evidence) or toks, run_dir / "transcripts")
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
    with tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=path.name + ".", delete=False) as handle:
        try:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
            os.chmod(handle.name, path.stat().st_mode & 0o777)
            os.replace(handle.name, path)
        except BaseException:
            os.unlink(handle.name)
            raise


def check(path: Path, hidden: Path, write: bool) -> tuple[list[str], str]:
    """What is wrong with one record (after replacing it, with write), and what it scores."""
    run_dir = path.parent
    record = json.loads(path.read_text())
    if record["prd_id"] not in PRD_LETTER:  # the task 7 fixture PRD: scanners only
        again = {**record["scores"], **scoring.scanner_scores(run_dir / "scans")}
    else:
        again = scoring.all_scores(PRD_LETTER[record["prd_id"]], run_dir / "scans", hidden)

    def wrong_with(record):
        """Format first: a block of the wrong shape cannot be compared."""
        shape = format_problems(record)
        return (shape, "") if shape else token_problems(record, run_dir)

    version, basis = record["schema_version"], ""
    problems = diff(record["scores"], again)
    if version == "1.1":
        wrong, basis = wrong_with(record)
        problems += wrong
    else:
        problems.append(f"record format {version}, not 1.1 (--write upgrades 1.0)")
    # Nothing committed with a run may hold a login (build.py scrubs; this re-checks).
    # Only what is committed: record.json, build.json and scans/ (workspace/, transcripts/
    # and the stream log are git-ignored and may legitimately mention the string).
    committed = [path, run_dir / "build.json", *(run_dir / "scans").rglob("*")]
    leaks = [f"{f.relative_to(run_dir)}: holds an sk-ant- token shape"
             for f in committed if f.is_file() and not f.is_symlink() and b"sk-ant-" in f.read_bytes()]
    problems += leaks
    if leaks:
        write = False
    if problems and write and version not in ("1.0", "1.1"):
        problems.append("not rewritten: unknown record format")
    elif problems and write:
        try:
            new = rewrite(record, again, run_dir)
        except RuntimeError as exc:
            problems.append(f"not rewritten: {exc}")
        else:
            replace(path, json.dumps(new, indent=2) + "\n")
            print("\n  ".join([f"WROTE {path}", *problems]))
            problems, basis = wrong_with(new)
    ht, cov, ch = (again[k] for k in ("hidden_tests", "requirement_coverage", "code_hardener"))
    partial = "" if ch["complete"] else (
        "; Code Hardener PARTIAL" if ch["ran"] else "; Code Hardener NOT SCORED")
    if ch["errored_scanners"]:
        partial += f", errored and not counted: {', '.join(ch['errored_scanners'])}"
    return problems, (f"hidden {ht['passed']}/{ht['total']}, coverage {cov['criteria_met']}/"
                      f"{cov['criteria_total']}, scanners reproduced (completion comes from build.json "
                      f"and is not recomputed), tokens {basis}{partial}")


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
        rel = path.relative_to(a.runs)
        try:
            problems, result = check(path, a.hidden.resolve(), a.write)
        except Exception as exc:  # one bad record must not stop the others from being checked
            problems, result = [f"cannot be checked: {type(exc).__name__}: {exc}"], ""
        if problems:
            bad += 1
            print(f"DIFF {rel}")
            for p in problems:
                print(f"  {p}")
        else:
            print(f"OK   {rel}: {result}")
    print(f"{len(records)} record(s), {bad} with a difference")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
