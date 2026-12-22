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


def hidden_tests(prd_letter: str, scans: Path, hidden: Path) -> dict:
    """The hidden-test score from the saved official attempts, scored by the sealed
    official_score(); the attempt that produced it is named for coverage()."""
    attempts = load_attempts(scans)
    launch = _launch(hidden)
    result = launch.official_score(prd_letter, attempts) if attempts else None
    cmap = json.loads((hidden / "criteria-map.json").read_text())[f"PRD-{prd_letter}"]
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
    test_rows = rows((scans / path.removeprefix("scans/")).read_text())
    if sum(r["outcome"] == "pass" for r in test_rows) != result["passed"]:
        raise RuntimeError(f"attempt {scored} rows disagree with the sealed summary")
    return {"ran": True, "passed": result["passed"], "failed": result["failed"],
            "errored": result["infrastructure"], "total": result["tests"],
            "raw_output_path": path, "_result": result, "_attempt": scored,
            "_criteria_total": total}


def coverage(prd_letter: str, scans: Path, hidden: Path, scored_attempt: int | None,
             result: dict | None) -> dict:
    """Criteria met over criteria total, from the sealed criteria map: a criterion is met
    only if every one of its mapped tests passed in the scored official attempt."""
    cmap = json.loads((hidden / "criteria-map.json").read_text())[f"PRD-{prd_letter}"]
    base = {"criteria_total": len(cmap), "criteria_met": None,
            "map_path": "hidden-tests/criteria-map.json (sealed)"}
    if result is None or result.get("ended_by_application") or result.get("infrastructure_cap"):
        return {**base, "criteria_met": 0}
    stdout = (scans / f"hidden-tests.attempt-{scored_attempt}.stdout.jsonl").read_text()
    met = criteria_met(cmap, rows(stdout))
    if result.get("criteria_passed") is not None and result["criteria_passed"] != met:
        raise RuntimeError(f"coverage {met} disagrees with the sealed summary's "
                           f"criteria_passed {result['criteria_passed']}")
    return {**base, "criteria_met": met}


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


# A scanner may skip only because the build has no files of its kind.
CH_ALLOWED_SKIP = "no_matching_files"
CH_DISMISSED = ("deferred", "false_positive", "fixed", "ignored")  # every status but open


def _ch_scan_fault(data: dict) -> str | None:
    """Why no scanner of this scan can have numbers, or None if every entry can be read."""
    scan, findings, skips = data.get("scan"), data.get("findings"), data.get("skipped_scanners")
    if not isinstance(scan, dict) or scan.get("status") != "completed":
        return f"the scan ended as {scan.get('status') if isinstance(scan, dict) else scan}"
    for part, entries, fields in (("findings", findings, ("id", "scanId", "scanner", "severity")),
                                  ("scannerResults", scan.get("scannerResults"), ("scanner", "status")),
                                  ("skipped_scanners", [] if isinstance(skips, str) else skips, ("scanner",))):
        if not isinstance(entries, list):
            return f"{part} is not a list: {entries}"[:300]
        for n, entry in enumerate(entries):
            if not isinstance(entry, dict) or not all(entry.get(k) and isinstance(entry[k], str) for k in fields):
                return f"{part}[{n}] is not an entry with {', '.join(fields)}"
    if len({f["id"] for f in findings}) != len(findings) or {f["scanId"] for f in findings} - {data.get("scan_id")}:
        return "a finding was delivered twice or is of another scan"
    said = scan.get("dispositionsSummary")
    said = said.get("totalDismissed") if isinstance(said, dict) else None
    got = sum(f.get("status") in CH_DISMISSED for f in findings)
    return None if type(said) is int and said == got else (
        f"the scan reports {said} dismissed findings, {got} were delivered")


def ch_scanners(data: dict) -> dict:
    """One entry per requested scanner, plus any the platform added that did something.

    One rule: a scanner has numbers only if the scan completed and delivered a list of all its
    findings, each once; the scanner has exactly one result, a success with no error; every
    finding of it has a known status; and it reports, as a whole number, as many as were
    delivered. Anything else is errored and has none, so a crash never reads as zero.
    The platform leaves dismissed findings out of its own count; the score keeps them, and
    `dismissed` and `dismissed_by` say how many they are and what dismissed them."""
    fault = _ch_scan_fault(data)
    data = data if not fault else {"requested_scanners": data.get("requested_scanners"), "scan": {}}
    skips = data.get("skipped_scanners") or []  # a text says why there is no list: no skip is then explained
    no_files = {s["scanner"] for s in skips if s.get("skipReason") == CH_ALLOWED_SKIP} if type(skips) is list else set()
    rows: dict[str, list] = {}
    for row in data["scan"].get("scannerResults") or []:
        rows.setdefault(row["scanner"], []).append(row)
    found: dict[str, list] = {}
    for finding in data.get("findings") or []:
        found.setdefault(finding["scanner"], []).append(finding)
    requested = data.get("requested_scanners") or []
    active = {n for n, got in rows.items() if any(r["status"] != "skipped" or r.get("error") or r.get("findingsCount") for r in got)}
    out = {}
    for name in [*requested, *sorted((active | set(found)) - set(requested), key=str)]:
        got, mine = rows.get(name, []), found.get(name, [])
        row = got[0] if len(got) == 1 else {}
        waved = [f for f in mine if f.get("status") in CH_DISMISSED]
        shown, said = len(mine) - len(waved), row.get("findingsCount")
        status, reason = "errored", None
        if fault:
            reason = fault
        elif len(got) != 1:
            reason = f"{len(got)} results for this scanner"
        elif row.get("error") or row.get("status") not in ("success", "skipped"):
            reason = str(row.get("error") or f"status {row.get('status')}")[:300]
        elif any(f.get("status") not in ("open", *CH_DISMISSED) or f["severity"].lower() not in SEVERITIES
                 for f in mine):
            reason = "a finding has an unknown status or severity"
        elif type(said) is not int or said != shown:
            reason = f"it reports {said} findings, {shown} were delivered"
        elif row["status"] == "skipped" and (mine or name not in no_files):
            reason = f"skipped, but not for {CH_ALLOWED_SKIP}"
        elif row["status"] == "skipped":
            status, reason = "skipped", CH_ALLOWED_SKIP
        else:
            status = "success"
        counts = dict.fromkeys(SEVERITIES, 0 if status == "success" else None)
        for finding in mine if status == "success" else []:
            counts[finding["severity"].lower()] += 1
        why: dict[str, int] = {}
        for finding in waved if status == "success" else []:
            said = str(finding.get("dismissedReason") or f"no reason given ({finding['status']})")
            why[said] = why.get(said, 0) + 1
        out[str(name)] = {"requested": name in requested, "status": status, "reason": reason, **counts,
                          "dismissed": len(waved) if status == "success" else None, "dismissed_by": why}
    return out


def _ch_block(scanners: dict, version, path) -> dict:
    """The totals of the requested scanners that succeeded; `note` gives the counts of those the
    platform added by itself, which it does for one app and not for another. `complete` is false if any errored: the
    totals are then a part, and `errored_scanners` says whose findings are not in them."""
    errored = sorted(n for n, s in scanners.items() if s["status"] == "errored")
    ran = any(s["requested"] and s["status"] == "success" for s in scanners.values())
    out = _empty(ran, version, path)
    for sev in SEVERITIES if ran else ():
        out[sev] = sum(s[sev] or 0 for s in scanners.values() if s["requested"])
    note = "; ".join([*([] if ran else ["no requested scanner ran, so nothing is scored"]), *(
        f"shown but not in the totals, added by the platform: {n} " + ("/".join(str(s[sev]) for sev in SEVERITIES)
        if s["status"] == "success" else s["status"]) for n, s in scanners.items() if not s["requested"])]) or None
    return {**out, "complete": ran and not errored, "note": note, "errored_scanners": errored,
            "scanners": scanners}


def ch_counts(raw: Path) -> dict:
    """Code Hardener findings of the scan, every status included, by severity and scanner."""
    data = json.loads(raw.read_text())
    return _ch_block(ch_scanners(data), data.get("tool_version"), f"scans/{raw.name}")


def scanner_scores(scans: Path) -> dict:
    """Counts for the three scanners from whatever raw output was saved; a tool whose
    output is absent did not run (ran false, counts null)."""
    meta_path = scans / "scanners.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    ch = scans / "code-hardener.json"
    zap = scans / "zap.json"
    nuc = scans / "nuclei.jsonl"
    return {
        "code_hardener": ch_counts(ch) if ch.exists() else _ch_block({}, None, None),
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
