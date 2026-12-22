#!/usr/bin/env python3
"""Validate the run-record schema against a fixture (positive control) and
against broken copies of it (negative controls).

Usage: python3 tests/test-schema.py   (needs the jsonschema package)
Exit 0 only if the fixture validates and every broken copy is rejected.
"""
import copy
import json
import sys
from pathlib import Path

try:
    import jsonschema
except ImportError:
    sys.exit("jsonschema is not installed: pip install jsonschema")

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "runs/schema/run-record.schema.json").read_text())
VALID = json.loads((ROOT / "tests/fixtures/run-record.valid.json").read_text())

jsonschema.Draft202012Validator.check_schema(SCHEMA)
validator = jsonschema.Draft202012Validator(SCHEMA)


def broken(mutate):
    rec = copy.deepcopy(VALID)
    mutate(rec)
    return rec


def scanned(status, count, **block):
    """A record whose gitleaks counted one high, and whose bandit is as given."""
    zero = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    ok = {"requested": True, "status": "success", "reason": None, **zero, "high": 1, "dismissed": 0, "dismissed_by": {}}
    other = {**ok, "status": status, "reason": "Traceback", **dict.fromkeys((*zero, "dismissed")), "high": count}
    return broken(lambda r: r["scores"]["code_hardener"].update({
        **zero, "high": 1, "ran": True, "complete": False, "note": None, "errored_scanners": ["bandit"],
        "scanners": {"gitleaks": ok, "bandit": other}, **block}))


CASES = [
    ("positive: one scanner errored, the other counted", scanned("errored", None), True),
    ("negative: an errored scanner with a count of zero", scanned("errored", 0), False),
    ("negative: a success with no counts", scanned("success", None), False),
    ("negative: ran, with no total", scanned("errored", None, high=None), False),
    ("negative: did not run, with totals", scanned("errored", None, ran=False), False),
    ("negative: complete, with an errored scanner in its list", scanned("errored", None, complete=True), False),
    ("negative: complete, with an errored scanner not in its list",
     scanned("errored", None, complete=True, errored_scanners=[]), False),
    ("negative: ran, with no scanner at all", scanned("errored", None, scanners={}), False),
    ("negative: ran, with no scanner that succeeded", (lambda r: r["scores"]["code_hardener"]["scanners"].pop("gitleaks") and r)(
        scanned("errored", None)), False),
    ("negative: did not run, with a requested scanner that succeeded", scanned("errored", None, ran=False, note="x", **dict.fromkeys(
        ("critical", "high", "medium", "low", "info"))), False),
    ("negative: nothing scored, and no note that says so", scanned("errored", None, ran=False, **dict.fromkeys(
        ("critical", "high", "medium", "low", "info"))), False),
    ("positive: fixture record validates", VALID, True),
    ("negative: unknown arm", broken(lambda r: r.update(arm="other")), False),
    ("negative: run_index 3", broken(lambda r: r.update(run_index=3)), False),
    ("negative: tokens block missing", broken(lambda r: r.pop("tokens")), False),
    ("negative: completion flag missing",
     broken(lambda r: r["completion"].pop("completed")), False),
    ("negative: bad seal hash",
     broken(lambda r: r["seal"].update(manifest_tree_sha256="xyz")), False),
    ("negative: unknown top-level field (e.g. llm_judge_score)",
     broken(lambda r: r.update(llm_judge_score=9)), False),
    ("negative: negative token count",
     broken(lambda r: r["tokens"].update(total=-1)), False),
    ("negative: intervention without kind",
     broken(lambda r: r["human_interventions"].append(
         {"at": "2000-01-01T00:00:00Z", "description": "x"})), False),
]

failures = 0
for name, record, want_valid in CASES:
    is_valid = validator.is_valid(record)
    ok = is_valid == want_valid
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:<58} valid={is_valid}")

print(f"\n{len(CASES) - failures} passed, {failures} failed")
sys.exit(1 if failures else 0)
