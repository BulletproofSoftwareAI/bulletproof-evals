#!/usr/bin/env python3
"""Compare the Code Hardener findings of two runs fairly.

    python3 harness/compare.py RECORD_JSON RECORD_JSON

Only requested scanners that succeeded in both runs are compared. The others are named with what
happened to them, and their findings are in no total.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scoring import SEVERITIES  # noqa: E402


def compare(a: dict, b: dict) -> tuple[dict, dict]:
    """(scanner -> both entries, for those that succeeded in both; the rest -> both states)"""
    one, two = (r["scores"]["code_hardener"]["scanners"] for r in (a, b))
    both, left_out = {}, {}
    for name in sorted(set(one) | set(two)):
        pair = one.get(name), two.get(name)
        states = tuple(s["status"] if s else "not run" for s in pair)
        if states == ("success", "success") and all(s["requested"] for s in pair):
            both[name] = pair
        else:
            left_out[name] = states
    return both, left_out


def row(name: str, entries) -> str:
    cells = ["/".join(str(sum(e[s] for e in part)) for s in SEVERITIES)
             + f" ({sum(e['dismissed'] for e in part)} dismissed)" for part in entries]
    return f"{name:<18}" + "".join(f"{c:<28}" for c in cells)


def main() -> int:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    a, b = (json.loads(Path(p).read_text()) for p in sys.argv[1:])
    both, left_out = compare(a, b)
    print(f"{'/'.join(SEVERITIES)}\n{'scanner':<18}{a['run_id']:<28}{b['run_id']}")
    for name, pair in both.items():
        print(row(name, [[e] for e in pair]))
    print(row("compared total", list(zip(*both.values()))) if both else
          "NOTHING TO COMPARE: no scanner succeeded in both runs")
    for name, (x, y) in left_out.items():
        print(f"left out: {name} ({x} / {y})")
    for r in (a, b):
        print(f"note on {r['run_id']}: {r['scores']['code_hardener']['note']}")
    return 0 if both else 1


if __name__ == "__main__":
    sys.exit(main())
