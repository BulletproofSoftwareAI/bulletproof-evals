#!/usr/bin/env python3
"""Re-compute every score in every run record from the sealed tests and the saved raw
scanner output (PLAN task 12). Called by scripts/rescore.sh.

    python3 harness/rescore.py --hidden DIR [--runs DIR] [--raw DIR] [--out DIR [--why TEXT]]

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
from tokens import FIELDS  # noqa: E402
from runfiles import LOGIN, BadRun, checksums, read_json, write_new  # noqa: E402
from w310 import PRD_LETTER, ROOT  # noqa: E402


def diff(a, b, path="", old=False):
    """Every field that differs. A record of the older format is compared in the fields it has."""
    if isinstance(a, dict) and isinstance(b, dict):
        return [d for key in sorted(set(a) if old else set(a) | set(b)) for d in diff(a.get(key), b.get(key), f"{path}.{key}", old)]
    return [] if a == b else [f"{path}: record {a!r} != recomputed {b!r}"]


def rescore(path: Path, hidden: Path, out: Path | None, why: str, run: Path, tree: str) -> tuple[list[str], dict]:
    """(problems, scores) of one run; with out, a new record in today's format is written there. tree: the seal in force."""
    record, scans = read_json(path), run / "scans"
    letter = PRD_LETTER.get(record["prd_id"])
    if not letter and record["prd_id"] != "fixture-prd":
        raise BadRun(f"{path}: names a PRD that this benchmark does not have: {record['prd_id']}")
    sealed = (record.get("seal") or {}).get("manifest_tree_sha256")
    if letter and sealed != tree:  # its attempts ran other tests: such a run is void (sealed/README.md)
        raise BadRun(f"{path}: was made under another seal ({sealed}) than the one in force ({tree}); it is void and not scored again")
    # The task 7 fixture PRD has no hidden tests: scanners only.
    again = scoring.all_scores(letter, scans, hidden) if letter else {**record["scores"], **scoring.scanner_scores(scans)}
    build = read_json(run / "build.json") if (run / "build.json").exists() else {}
    tokens = scoring.token_block(build, run / "transcripts") if build.get("tokens") else record["tokens"]
    sums, old = checksums(scans, run), record["schema_version"] == "1.0"
    changed = diff(record["scores"], again, old=old) + diff({k: record["tokens"].get(k) for k in (*FIELDS, "total")}, tokens, ".tokens", old=True)
    changed += [d for k in ("by_agent", "by_phase") if k in record["tokens"] for d in diff(record["tokens"][k], tokens.get(k), f".tokens.{k}")]
    if not build.get("tokens") and any(record["tokens"].get(k) is not None for k in (*FIELDS, "total")):
        changed.append("build.json: has no token count to compare the record's with")
    changed += [f"{name}: changed, added or removed since the record was written (SHA-256 {was} != {sums.get(name)})"
                for name, was in sorted((dict.fromkeys(sums) | record.get("raw_files", sums)).items()) if was != sums.get(name)]
    # What is committed with a run must not hold a login (build.py scrubs; this re-checks).
    problems = changed + [f"{f.name}: holds text shaped like a login" for f in (path, run / "build.json") if f.exists() and LOGIN.search(json.dumps(read_json(f)))]
    if out and changed and not why:
        problems.append("no new record written: it would differ from the old one, so --why must give the reason")
    elif out:
        write_new({out: {**record, **({"replaces": {"schema_version": record["schema_version"], "differences": changed, "reason": why}} if changed else {}),
                         "schema_version": "1.1", "scores": again, "raw_files": sums, "tokens": tokens}})
    return problems, again


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hidden", type=Path, required=True)
    ap.add_argument("--runs", type=Path, default=ROOT / "runs")
    ap.add_argument("--raw", type=Path, help="where the raw answers are, if not beside the records: the folder of the older runs")
    ap.add_argument("--out", type=Path, help="write a new record of each run under this folder, never over an old one")
    ap.add_argument("--why", default="", help="the reason, kept in every new record whose scores differ from the old one's")
    a = ap.parse_args()
    seal = subprocess.run([str(ROOT / "scripts/verify-seal.sh"), str(a.hidden)],
                          capture_output=True, text=True)
    print((seal.stdout + seal.stderr).strip())
    if seal.returncode != 0:
        print(f"REFUSED: verify-seal exited {seal.returncode}; nothing was scored")
        return 3
    tree = seal.stdout.rpartition("(tree-sha256 ")[2].partition(")")[0]  # as verify-seal.sh prints it
    records = sorted(a.runs.glob("*/*/run-*/record.json"))
    if not records:
        print(f"no run records under {a.runs}")
        return 1
    bad = 0
    for path in records:
        rel = path.relative_to(a.runs)
        try:
            problems, again = rescore(path, a.hidden.resolve(), a.out and a.out / rel, a.why, (a.raw or a.runs) / rel.parent, tree)
        except Exception as exc:  # noqa: BLE001 - one bad run never stops the others
            problems = [str(exc) if isinstance(exc, BadRun) else f"cannot be scored: {type(exc).__name__}: {exc}"]
        if problems:
            bad += 1
            print(f"DIFF {rel}")
            for p in problems:
                print(f"  {LOGIN.sub('[text shaped like a login]', p)}")
        else:
            ht, cov = again["hidden_tests"], again["requirement_coverage"]
            print(f"OK   {rel}: FUNCTION {cov['criteria_met']}/{cov['criteria_total']} "
                  f"(tests {ht['passed']}/{ht['total']}), SECURITY "
                  f"{cov['security_met']}/{cov['security_total']}, scanners reproduced "
                  "(tokens as in build.json; completion is not checked)")
    print(f"{len(records)} record(s), {bad} with a difference")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
