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


def idle(**change):
    return [{"at_start": 71.5, "lowest": 40, "median": 55.2, "samples": 12, "void": False, **change}]


CASES = [
    ("positive: fixture record validates", VALID, True),
    ("positive: idle percentages of the scoring",
     broken(lambda r: r["environment"].update(scoring_idle_percent=idle())), True),
    ("positive: a record of the first hidden set, without a security number",
     json.loads((ROOT / "tests/fixtures/rescore-runs/prd-a/plain/run-1/record.json").read_text()), True),
    ("positive: function and security as two numbers",
     broken(lambda r: r["scores"]["requirement_coverage"].update(security_total=21, security_met=14)), True),
    ("negative: security number below 0",
     broken(lambda r: r["scores"]["requirement_coverage"].update(security_total=21, security_met=-1)), False),
    ("negative: idle percentage over 100",
     broken(lambda r: r["environment"].update(scoring_idle_percent=idle(lowest=101))), False),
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
