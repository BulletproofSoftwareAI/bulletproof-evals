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
    asked = {name: {**e, "tool_version": scores["code_hardener"]["tool_version"]} for name, e in scores["code_hardener"]["scanners"].items()}
    if not asked:  # no answer that can be read names no scanner: then Code Hardener itself did not measure
        asked = {"code_hardener": {"state": "failed", "reason": scores["code_hardener"].get("reason") or "its answer names no scanner", "tool_version": None}}
    return record["prd_id"], record["run_id"], {**asked, "zap": scores["zap"], "nuclei": scores["nuclei"]}


def main() -> int:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    (prd_a, name_a, a), (prd_b, name_b, b) = (entries(Path(p)) for p in sys.argv[1:])
    if prd_a != prd_b:
        raise BadRun(f"two different PRDs, {prd_a} and {prd_b}")
    missing = {"state": "failed", "reason": "it is not in the record", "tool_version": None}
    names = set(a) | set(b)
    if ("code_hardener" in a) != ("code_hardener" in b):  # the other run names its scanners: each is refused, with this reason
        names.remove("code_hardener")
    pairs = {n: tuple(e.get(n) or e.get("code_hardener", missing) for e in (a, b)) for n in sorted(names)}
    both = {n: p for n, p in pairs.items() if all(e["state"] == "measured" for e in p) and p[0]["tool_version"] == p[1]["tool_version"] is not None}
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
              + (f"; versions {x['tool_version']} and {y['tool_version']}" if x["state"] == y["state"] == "measured" else ""))
    return 1 if refused else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BadRun as problem:
        sys.exit(f"not compared: {problem}")
