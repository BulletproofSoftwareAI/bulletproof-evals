#!/usr/bin/env python3
"""Compare the scanner findings of two runs, scanner by scanner.

    python3 harness/compare.py RECORD_JSON RECORD_JSON

A scanner is compared only if it measured in both runs. Every other one is named with its reason, and its
findings are in no total. Exit 0 if every scanner was compared or had nothing to measure in both runs.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from runfiles import SEVERITIES, BadRun, read_json  # noqa: E402


def entries(path: Path) -> tuple[str, str, dict]:
    record = read_json(path)
    if record.get("schema_version") != "1.1":
        raise BadRun(f"{path}: an older record has no state per scanner; make a new one with rescore.py --out")
    scores = record["scores"]
    source = {**dict.fromkeys(scores["code_hardener"]["scanners"], scores["code_hardener"]), "zap": scores["zap"], "nuclei": scores["nuclei"]}
    found = {**scores["code_hardener"]["scanners"], "zap": scores["zap"], "nuclei": scores["nuclei"]}
    return record["prd_id"], record["run_id"], {name: {**e, "version": source[name]["tool_version"]} for name, e in found.items()}


def main() -> int:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    (prd_a, name_a, a), (prd_b, name_b, b) = (entries(Path(p)) for p in sys.argv[1:])
    if prd_a != prd_b:
        raise BadRun(f"two different PRDs, {prd_a} and {prd_b}")
    missing = {"state": "failed", "reason": "it is not in the record", "version": None}
    pairs = {n: (a.get(n, missing), b.get(n, missing)) for n in sorted(set(a) | set(b))}
    both = {n: p for n, p in pairs.items() if all(e["state"] == "measured" for e in p) and p[0]["version"] == p[1]["version"]}
    print(f"{'/'.join(SEVERITIES)}\n{'':<22}{name_a:<26}{name_b}")
    for name, pair in [*both.items(), (f"total of {len(both)} scanners", None)]:
        sums = [[sum(p[side][s] for p in ([pair] if pair else both.values())) for s in SEVERITIES] for side in (0, 1)]
        print(f"{name:<22}" + "".join(f"{'/'.join(map(str, s)):<26}" for s in sums))
    refused = 0
    for name in pairs.keys() - both.keys():
        x, y = pairs[name]
        nothing = x["state"] == y["state"] == "nothing_to_measure"
        refused += not nothing
        print(f"{'nothing to measure' if nothing else 'NOT COMPARED'} {name}: {name_a} {x['state']} ({x['reason']}); {name_b} {y['state']} ({y['reason']})"
              + (f"; versions {x['version']} and {y['version']}" if x["state"] == y["state"] == "measured" else ""))
    return 1 if refused else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BadRun as problem:
        sys.exit(f"not compared: {problem}")
