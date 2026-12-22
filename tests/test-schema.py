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


COUNTS = {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
NULLS = dict.fromkeys(COUNTS)
sys.path.insert(0, str(ROOT / "harness"))
from w310 import CH_SCANNERS  # noqa: E402


def partial(errored_counts):
    """A record whose bandit errored while gitleaks counted."""
    def mutate(r):
        r["scores"]["code_hardener"].update(
            ran=True, complete=False, errored_scanners=["bandit"], **COUNTS, scanners={
                "gitleaks": {"requested": True, "status": "success", "reason": None,
                             "coverage": "measured", **COUNTS},
                **{n: {"requested": True, "status": "skipped", "reason": "no_matching_files",
                       "coverage": None, **NULLS} for n in CH_SCANNERS if n not in ("bandit", "gitleaks")},
                "bandit": {"requested": True, "status": "errored", "reason": "Traceback",
                           "coverage": "not_measured", **errored_counts}})
    return broken(mutate)


def complete_into(record):
    ch = record["scores"]["code_hardener"]
    ch.update(complete=True, errored_scanners=[])
    ch["scanners"]["bandit"].update(status="success", reason=None, critical=0, high=0, medium=0, low=0, info=0)


def without(record, name):
    """The scanner's entry gone, everything else as it was."""
    del record["scores"]["code_hardener"]["scanners"][name]


def skip(record, name, **change):
    record["scores"]["code_hardener"]["scanners"][name].update(
        {"status": "skipped", "reason": "no_matching_files", "coverage": None, **NULLS, **change})


def missing_into(record, requested=False):
    ch = record["scores"]["code_hardener"]
    ch.update(complete=True, errored_scanners=[])
    ch["scanners"]["bandit"].update(status="missing", requested=requested)


def partial_into(record):
    record["scores"] = partial(NULLS)["scores"]


def broken_complete():
    record = partial(NULLS)
    record["scores"]["code_hardener"].update(complete=True, errored_scanners=[])
    return record


def counted(phase="2.5", **change):
    """A record with a filled token block of one agent and one phase."""
    row = {"input": 1, "output": 2, "cache_read": 3, "cache_creation": 4, "total": 10}
    agent = {"agent": "s", "type": "t", "description": None, "phase": phase, "phase_source": "time",
             "models": ["m"], "replies": 1, "max_context": 8, **row}
    return broken(lambda r: r["tokens"].update(
        **{**row, "by_agent": [agent], "by_phase": [{"phase": phase, "replies": 1, **row}], **change}))


def with_agent(**change):
    record = counted()
    record["tokens"]["by_agent"][0].update(change)
    return record


CASES = [
    ("positive: a filled token breakdown", counted(), True),
    ("negative: a subagent with no phase", with_agent(phase=None), False),
    ("negative: a main session kept in one phase", with_agent(type="main"), False),
    ("positive: a main session", with_agent(type="main", phase=None), True),
    ("negative: a phase that is not a number", counted(phase="two"), False),
    ("negative: a total with one breakdown missing", counted(by_agent=None), False),
    ("positive: fixture record validates", VALID, True),
    ("positive: one scanner errored, the others counted", partial(NULLS), True),
    ("negative: an errored scanner with zero counts", partial(dict.fromkeys(COUNTS, 0)), False),
    ("negative: complete, with a scanner errored", broken_complete(), False),
    ("negative: complete, with a scanner errored and named",
     broken(lambda r: (partial_into(r), r["scores"]["code_hardener"].update(complete=True))), False),
    ("negative: did not run, with zero counts",
     broken(lambda r: r["scores"]["code_hardener"].update(COUNTS)), False),
    ("negative: errored_scanners missing",
     broken(lambda r: r["scores"]["code_hardener"].pop("errored_scanners")), False),
    ("negative: an errored scanner with no reason",
     broken(lambda r: (partial_into(r), r["scores"]["code_hardener"]["scanners"]["bandit"].update(reason=None))),
     False),
    ("negative: complete with a scanner missing", broken(lambda r: (partial_into(r), missing_into(r))), False),
    ("positive: a scanner skipped for a reason", broken(lambda r: (partial_into(r), complete_into(r), skip(r, "bandit"))), True),
    ("negative: a skipped scanner with no reason",
     broken(lambda r: (partial_into(r), complete_into(r), skip(r, "bandit", reason=None))), False),
    *[(f"negative: a scan that ran without {n}",
       broken(lambda r, n=n: (partial_into(r), complete_into(r), without(r, n))), False) for n in CH_SCANNERS],
    ("negative: complete with a scanner named as errored", broken(lambda r: (partial_into(r), complete_into(r),
        r["scores"]["code_hardener"].update(errored_scanners=["x"]))), False),
    ("negative: ran with no counts", broken(lambda r: (partial_into(r), complete_into(r),
        r["scores"]["code_hardener"].update(high=None))), False),
    ("negative: ran with no scanners", broken(lambda r: (partial_into(r), complete_into(r),
        r["scores"]["code_hardener"].update(scanners={}))), False),
    ("negative: ran with only an errored scanner", broken(lambda r: (partial_into(r), skip(r, "gitleaks"))), False),
    ("negative: an errored scanner named twice", broken(lambda r: (partial_into(r), r["scores"]["code_hardener"].update(errored_scanners=["bandit"] * 2))), False),
    ("negative: errored_scanners names one that did not", broken(lambda r: r["scores"]["code_hardener"].update(complete=False, errored_scanners=["bandit"])), False),
    ("negative: complete but not run", broken(lambda r: (partial_into(r), complete_into(r),
        r["scores"]["code_hardener"].update(ran=False, **NULLS))), False),
    ("negative: a finished scanner with no counts", broken(lambda r: (partial_into(r), complete_into(r),
        r["scores"]["code_hardener"]["scanners"]["bandit"].update(high=None))), False),
    ("positive: the same record without the fault", broken(lambda r: (partial_into(r), complete_into(r))), True),
    ("negative: a breakdown with no total", counted(total=None, input=None, output=None, cache_read=None,
                                                    cache_creation=None), False),
    ("negative: a skipped scanner with zero for every count",
     broken(lambda r: (partial_into(r), complete_into(r), r["scores"]["code_hardener"]["scanners"]["bandit"].update(
         status="skipped", reason="x"))), False),
    ("negative: a skipped scanner with some counts",
     broken(lambda r: (partial_into(r), complete_into(r), skip(r, "bandit", high=0))), False),
    ("negative: a success with a reason it failed", broken(lambda r: (partial_into(r), complete_into(r),
        r["scores"]["code_hardener"]["scanners"]["bandit"].update(reason="Traceback"))), False),
    ("negative: a model named twice", with_agent(models=["m", "m"]), False),
    ("negative: a token total with no breakdown", counted(by_agent=None, by_phase=None), False),
    ("negative: per-phase tokens missing",
     broken(lambda r: r["tokens"].pop("by_phase")), False),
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
     counted(input=-1), False),
    ("negative: ran with a requested scanner missing", broken(lambda r: (partial_into(r), missing_into(r, True),
        r["scores"]["code_hardener"].update(complete=False))), False),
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
