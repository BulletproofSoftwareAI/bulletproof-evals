"""Pure scoring functions: raw saved output in, scores out. No model judges anything.

score.py calls these right after the tools run, and rescore.py calls the same
functions on the committed raw output, so a re-score is the same computation.
"""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "info")


# ---------------------------------------------------------------- hidden tests
def _launch(hidden: Path):
    """The sealed launch module (it scores official runs: official_score/official_result)."""
    sys.dont_write_bytecode = True  # importing must never add a .pyc to the sealed directory
    if str(hidden) not in sys.path:
        sys.path.insert(0, str(hidden))
    return importlib.import_module("launch")


def load_attempts(scans: Path) -> list[tuple[str, str, bool]]:
    """(stdout, stderr, host_ok) per official attempt, in the order they ran."""
    attempts = []
    n = 1
    while (scans / f"hidden-tests.attempt-{n}.stdout.jsonl").exists():
        stdout = (scans / f"hidden-tests.attempt-{n}.stdout.jsonl").read_text()
        stderr = (scans / f"hidden-tests.attempt-{n}.stderr.txt").read_text()
        host_after = scans / f"hidden-tests.attempt-{n}.host-check-after.txt"
        host_ok = host_after.exists() and host_after.read_text().startswith("exit 0")
        attempts.append((stdout, stderr, host_ok))
        n += 1
    return attempts


def rows(stdout: str) -> list[dict]:
    out = []
    for line in stdout.splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            if not row.get("summary"):
                out.append(row)
    return out


def two_groups(cmap: dict[str, list[str]]) -> tuple[dict, dict]:
    """(function, security): the two scores are never added up. Security criteria hold "-S"."""
    return ({c: t for c, t in cmap.items() if "-S" not in c}, {c: t for c, t in cmap.items() if "-S" in c})


def hidden_tests(prd_letter: str, scans: Path, hidden: Path) -> dict:
    """The FUNCTION test counts from the saved official attempts, scored by the sealed
    official_score(); the attempt that produced it is named for coverage(). A security
    criterion has one test, so coverage() already gives those counts."""
    attempts = load_attempts(scans)
    launch = _launch(hidden)
    result = launch.official_score(prd_letter, attempts) if attempts else None
    cmap = two_groups(json.loads((hidden / "criteria-map.json").read_text())[f"PRD-{prd_letter}"])[0]
    total = len(cmap)
    tests_total = sum(len(v) for v in cmap.values())
    if result is None:
        # No scored run (no attempts, or a rerun still owed after the last one): every
        # test counts as failed in the report (PLAN task 8); ran stays false.
        return {"ran": False, "passed": 0, "failed": tests_total, "errored": 0,
                "total": tests_total, "raw_output_path": None, "_result": None,
                "_attempt": None, "_criteria_total": total}
    # Which attempt scored: the first whose official_result is not None (official_score's rule).
    scored = None
    for i, (stdout, stderr, _ok) in enumerate(attempts, 1):
        if launch.void_run(stdout, stderr):
            continue
        if launch.official_result(prd_letter, stdout, stderr) is not None:
            scored = i
            break
    if result.get("ended_by_application") or result.get("infrastructure_cap"):
        # Zero on every criterion: every test counts as failed in the report.
        path = None if scored is None else f"scans/hidden-tests.attempt-{scored}.stdout.jsonl"
        return {"ran": True, "passed": 0, "failed": tests_total, "errored": 0,
                "total": tests_total, "raw_output_path": path, "_result": result,
                "_attempt": scored, "_criteria_total": total}
    if scored is None:
        raise RuntimeError("official_score gave a result no attempt produced")
    path = f"scans/hidden-tests.attempt-{scored}.stdout.jsonl"
    test_rows = [r for r in rows((scans / path.removeprefix("scans/")).read_text())
                 if any(r["test_id"] in tests for tests in cmap.values())]
    passed = sum(r["outcome"] == "pass" for r in test_rows)
    return {"ran": True, "passed": passed, "failed": len(test_rows) - passed,
            "errored": result["infrastructure"], "total": len(test_rows),
            "raw_output_path": path, "_result": result, "_attempt": scored,
            "_criteria_total": total}


def coverage(prd_letter: str, scans: Path, hidden: Path, scored_attempt: int | None,
             result: dict | None) -> dict:
    """Criteria met over criteria total, once for function (criteria_*) and once for security
    (security_*), from the sealed criteria map: a criterion is met only if every one of its
    mapped tests passed in the scored official attempt."""
    function, security = two_groups(json.loads((hidden / "criteria-map.json").read_text())[f"PRD-{prd_letter}"])
    base = {"criteria_total": len(function), "criteria_met": None,
            "security_total": len(security), "security_met": None,
            "map_path": "hidden-tests/criteria-map.json (sealed)"}
    if result is None or result.get("ended_by_application") or result.get("infrastructure_cap"):
        return {**base, "criteria_met": 0, "security_met": 0}
    stdout = (scans / f"hidden-tests.attempt-{scored_attempt}.stdout.jsonl").read_text()
    met = {"function": criteria_met(function, rows(stdout)), "security": criteria_met(security, rows(stdout))}
    for name, count in met.items():
        sealed = result.get(name, {"passed": count})["passed"]  # a run of the first set has no such part
        if sealed != count:
            raise RuntimeError(f"coverage {count} disagrees with the sealed summary's {name} {sealed}")
    return {**base, "criteria_met": met["function"], "security_met": met["security"]}


def criteria_met(cmap: dict[str, list[str]], test_rows: list[dict]) -> int:
    outcome = {r["test_id"]: r["outcome"] for r in test_rows}
    return sum(all(outcome.get(t) == "pass" for t in tests) for tests in cmap.values())


# ---------------------------------------------------------------- scanners
def _empty(ran: bool, version, path) -> dict:
    return {"ran": ran, "tool_version": version, **{s: (0 if ran else None) for s in SEVERITIES},
            "raw_output_path": path}


def zap_counts(raw: Path, version: str) -> dict:
    """ZAP baseline JSON: one count per alert type, by riskcode (3 high, 2 medium, 1 low,
    0 informational). ZAP has no critical level, so critical is 0."""
    data = json.loads(raw.read_text())
    out = _empty(True, version, f"scans/{raw.name}")
    names = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            out[names.get(str(alert.get("riskcode")), "info")] += 1
    return out


def nuclei_counts(raw: Path, version: str) -> dict:
    """Nuclei JSONL: one count per result line, by info.severity (unknown counts as info)."""
    out = _empty(True, version, f"scans/{raw.name}")
    for line in raw.read_text().splitlines():
        if not line.strip():
            continue
        sev = (json.loads(line).get("info", {}).get("severity") or "info").lower()
        out[sev if sev in SEVERITIES else "info"] += 1
    return out


def ch_counts(raw: Path) -> dict:
    """Code Hardener findings of the scan, every status included, by severity."""
    data = json.loads(raw.read_text())
    if not ch_complete(data):
        return _empty(False, data.get("tool_version"), f"scans/{raw.name}")
    out = _empty(True, data.get("tool_version"), f"scans/{raw.name}")
    for finding in data.get("findings", []):
        sev = (finding.get("severity") or "info").lower()
        out[sev if sev in SEVERITIES else "info"] += 1
    return out


# A requested scanner may skip only because the build has no files of its kind.
CH_ALLOWED_SKIPS = {"no_matching_files"}


def ch_complete(data: dict) -> bool:
    """The scan completed and every requested scanner either succeeded or skipped only
    because the build has no files of its kind. An errored scanner, any other skip, a
    scanner missing from the results, or an unreadable skip list means it did not run."""
    scan = data.get("scan") or {}
    requested = data.get("requested_scanners")
    skipped = data.get("skipped_scanners")
    if scan.get("status") != "completed" or not requested or not isinstance(skipped, list):
        return False
    status = {r.get("scanner"): r.get("status") for r in scan.get("scannerResults") or []}
    no_files = {s.get("scanner") for s in skipped if s.get("skipReason") in CH_ALLOWED_SKIPS}
    for name in requested:
        if status.get(name) == "success":
            continue
        if status.get(name) == "skipped" and name in no_files:
            continue
        return False
    return True


def scanner_scores(scans: Path) -> dict:
    """Counts for the three scanners from whatever raw output was saved; a tool whose
    output is absent did not run (ran false, counts null)."""
    meta_path = scans / "scanners.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    ch = scans / "code-hardener.json"
    zap = scans / "zap.json"
    nuc = scans / "nuclei.jsonl"
    return {
        "code_hardener": ch_counts(ch) if ch.exists() else _empty(False, None, None),
        "zap": zap_counts(zap, meta.get("zap_version")) if zap.exists()
        else _empty(False, meta.get("zap_version"), None),
        "nuclei": nuclei_counts(nuc, meta.get("nuclei_version")) if nuc.exists()
        else _empty(False, meta.get("nuclei_version"), None),
    }


def all_scores(prd_letter: str, scans: Path, hidden: Path) -> dict:
    ht = hidden_tests(prd_letter, scans, hidden)
    cov = coverage(prd_letter, scans, hidden, ht.pop("_attempt"), ht.pop("_result"))
    ht.pop("_criteria_total", None)
    return {"hidden_tests": ht, **scanner_scores(scans), "requirement_coverage": cov}
