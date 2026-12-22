"""Pure scoring functions: raw saved output in, scores out. No model judges anything.

score.py calls these right after the tools run, and rescore.py calls the same
functions on the committed raw output, so a re-score is the same computation.
"""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

from w310 import CH_SCANNERS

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


# A requested scanner may skip only because the build has no files of its kind.
CH_ALLOWED_SKIPS = {"no_matching_files"}
# Skip reasons of the platform's scanners this configuration never asked for.
CH_NOT_ASKED = {"not_in_profile", "llm_not_opted_in"}
# Skips of a scanner the platform added by itself that take nothing from the configured
# scan: nothing of its kind in the build, or a tool this platform or configuration lacks.
# Any other reason (a truncated file inventory, say) means part of the build went unread.
CH_HARMLESS_SKIPS = CH_NOT_ASKED | CH_ALLOWED_SKIPS | {
    "no_api_spec", "no_postman_collection", "no_pact_contracts", "no_target_url",
    "tool_not_installed", "binary_not_found"}
# The platform's word for a scanner that produced no evidence that it ran: a failure.
CH_VACUOUS = "vacuous_success"
CH_NO_REASON = "no reason given"


def ch_skips(data: dict) -> tuple[dict[str, set], bool]:
    """Every skip reason given per scanner, and whether the whole list could be read: one bad
    entry must not hide what the others say."""
    skipped = data.get("skipped_scanners")
    rows = skipped if isinstance(skipped, list) else []
    good = [s for s in rows if isinstance(s, dict) and isinstance(s.get("scanner"), str) and s["scanner"]
            and isinstance(s.get("skipReason"), (str, type(None)))]
    out: dict[str, set] = {}
    for s in good:
        out.setdefault(s["scanner"], set()).add(s.get("skipReason"))
    return out, isinstance(skipped, list) and len(good) == len(rows)


def _object(value) -> dict:
    return value if isinstance(value, dict) else {}


def ch_results(data: dict) -> list[dict]:
    """The platform's result rows. One that cannot be read is an error of an unnamed scanner."""
    rows = _object(data.get("scan")).get("scannerResults")
    return [r if isinstance(r, dict) and isinstance(r.get("scanner"), str) and r["scanner"] else
            {"scanner": "unnamed scanner", "status": "error", "error": "a result row that cannot be read"}
            for r in (rows if isinstance(rows, list) else [])]


def ch_reasons(data: dict) -> dict[str, set]:
    """Every skip reason per scanner, from the skip list and the scanner's own result."""
    listed = ch_skips(data)[0]
    out = {name: {r or CH_NO_REASON for r in given} for name, given in listed.items()}
    for r in ch_results(data):
        if r.get("skipReason"):
            out.setdefault(r["scanner"], set()).add(str(r["skipReason"]))
        elif r.get("status") == "skipped" and r["scanner"] not in listed:
            out.setdefault(r["scanner"], set()).add(CH_NO_REASON)
    return out


def _number(value) -> bool:
    return type(value) is int and value >= 0


def _open(finding: dict) -> bool:
    """Not dismissed: only these are in the platform's own counts."""
    return finding.get("status") in (None, "open") and not finding.get("dismissedAt")


def ch_requested(data: dict) -> list[str]:
    """The scanners asked for; none if the list cannot be read or is not the benchmark's own
    set, and then no scan counts."""
    asked = data.get("requested_scanners")
    if not isinstance(asked, list) or not all(isinstance(n, str) and n for n in asked):
        return []
    if set(asked) != set(CH_SCANNERS):
        return []
    return list(dict.fromkeys(asked))


def ch_status(data: dict) -> dict[str, tuple[dict, str]]:
    """Each scanner's result row and how it ended: success, skipped or errored (any other
    word of the platform, an error text beside any of them, or no evidence that it ran). If
    it has two rows, an error stands, and two rows that disagree are an error, as is a
    success that its own disposition calls skipped."""
    out: dict[str, tuple[dict, str]] = {}
    reasons = ch_reasons(data)
    for r in ch_results(data):
        name, status = r["scanner"], r.get("status")
        if status == "success" and reasons.get(name) and not r.get("error"):
            r = {**r, "error": f"success, but also skipped: {', '.join(sorted(reasons[name]))}"}
        if status not in ("success", "skipped") or r.get("error") or CH_VACUOUS in reasons.get(name, ()):
            status = "errored"
        if name not in out or out[name][1] != "errored":
            if name in out and out[name][1] != status:
                said = [str(x["error"]) for x in (out[name][0], r) if x.get("error")]
                said.append(f"two results that disagree: {out[name][1]}, {status}")
                r, status = {**r, "error": "; ".join(said)}, "errored"
            out[name] = (r, status)
    for name, given in reasons.items():  # named only in the skip list, as one that did not work
        if name not in out and CH_VACUOUS in given:
            out[name] = ({"scanner": name, "status": "skipped"}, "errored")
    return out


def ch_findings(data: dict) -> list | None:
    """The findings, or None if they cannot be read or are not exactly what the scan found:
    the collector lost some, one has no id or is there twice, or they are not as many as the
    platform's own counts say. Those counts leave out dismissed findings (`totalDismissed` gives them). Only a
    scanner that errored may have claimed more than it delivered: its counts are null."""
    found = data.get("findings")
    if data.get("findings_error") or not isinstance(found, list) or not all(
            isinstance(f, dict) and all(isinstance(f.get(k), str) and f[k] for k in ("severity", "scanner"))
            and f["severity"].lower() in SEVERITIES for f in found):
        return None
    ids = [f.get("id") for f in found]
    if not all(isinstance(i, str) and i for i in ids) or len(set(ids)) != len(ids):
        return None
    scan = _object(data.get("scan"))
    summary = scan.get("findingsSummary")
    summary = summary if isinstance(summary, list) else []
    if not all(isinstance(f, dict) and all(isinstance(f.get(k), str) for k in ("id", "scanner", "severity"))
               for f in summary):
        return None
    listed, statuses = [f["scanner"] for f in summary], ch_status(data)
    # Every finding the platform lists is here as it lists it, unless its scanner errored.
    here = {(f["id"], f["scanner"], f["severity"].lower()) for f in found}
    if any((f["id"], f["scanner"], f["severity"].lower()) not in here for f in summary
           if statuses.get(f["scanner"], ({}, ""))[1] != "errored"):
        return None
    undelivered, unsure = 0, False
    for name, (_row, status) in statuses.items():
        claims = [r["findingsCount"] for r in ch_results(data)
                  if r["scanner"] == name and _number(r.get("findingsCount"))]
        if status == "errored":  # its row may have no count, but the platform lists what it kept
            claims.append(listed.count(name))
        mine = [f for f in found if f["scanner"] == name]
        short = max(claims, default=0) - len(mine)
        if status != "errored" and (short > 0 or claims and max(claims) < sum(map(_open, mine))):
            return None
        undelivered += max(0, short)
        # Fewer open than it says may be dismissed ones, or lost ones.
        unsure = unsure or status == "success" and not claims or (
            status != "errored" and bool(claims) and sum(map(_open, mine)) < max(claims))
    # Open and dismissed findings are held against their own totals: one cannot stand in for
    # the other. A gap must be the errored scanners', and no other one's by any reading.
    claimed = {s: n for s, n in _object(scan.get("findingsCount")).items() if s in SEVERITIES and _number(n)}
    left = {s: sum(f["severity"].lower() == s and _open(f) for f in found) for s in claimed}
    over = [left[s] - n for s, n in claimed.items()]
    dismissed = _object(scan.get("dispositionsSummary")).get("totalDismissed")
    if _number(dismissed):
        over.append(sum(not _open(f) for f in found) - dismissed)
    gap = sum(max(0, -n) for n in over)
    if any(n > 0 for n in over) or gap > undelivered or gap > 0 and unsure:
        return None
    return found


def ch_shown_whole(data: dict) -> bool:
    """Whether the saved output can show that nothing is missing from it: the platform's
    totals are there, as numbers, to check the findings against, every scanner it counts as
    skipped is in the results or the skip list, and it ran no more tools than have a result."""
    scan = _object(data.get("scan"))
    counts, summary = _object(scan.get("findingsCount")), _object(scan.get("dispositionsSummary"))
    listed, readable = ch_skips(data)
    known = set(listed) | {r["scanner"] for r in ch_results(data) if r.get("status") == "skipped"}
    return (readable and all(_number(counts.get(s)) for s in SEVERITIES)
            and all(_number(summary.get(k)) for k in ("totalDismissed", "skippedScannerCount"))
            and len(known) >= summary["skippedScannerCount"]
            and (not _number(scan.get("toolsExecuted")) or scan["toolsExecuted"] <= len(ch_results(data))))


def ch_scanners(data: dict) -> dict:
    """One entry per requested scanner, plus any the platform added itself. An errored or
    missing scanner has null counts, and so has a skipped one that reported nothing: none is
    ever readable as zero findings. If a scanner has two results and one is an error, the
    error stands. `coverage` is the platform's own word for whether a scanner
    that finished measured anything ("not_measured": it found nothing of its kind to check)."""
    requested, results = ch_requested(data), ch_status(data)
    reasons = ch_reasons(data)
    counts: dict[str, dict[str, int]] = {}
    found = ch_findings(data)
    for finding in found or []:
        sev = finding["severity"].lower()
        slot = counts.setdefault(finding["scanner"], {s: 0 for s in SEVERITIES})
        slot[sev] += 1
    # Every other scanner of the platform is listed as skipped too: those say nothing here.
    added = {n for n, (_row, status) in results.items()
             if status != "skipped"
             or not CH_NOT_ASKED & reasons.get(n, set())}
    added |= {n for n, given in reasons.items() if not given <= CH_NOT_ASKED}
    added = (added | set(counts)) - set(requested)
    out = {}
    for name in [*requested, *sorted(added)]:
        result, status = results.get(name, (None, "missing"))
        reason = "no result for this scanner in the scan"
        if result is not None:
            reason = None
            if status == "errored":
                reason = str(result.get("error") or ", ".join(sorted(reasons.get(name, ())))
                             or f"{CH_NO_REASON} (status {result.get('status')})")[:300]
            elif status == "skipped":
                reason = ", ".join(sorted(reasons.get(name, ()))) or CH_NO_REASON
        elif name in reasons and name not in requested:  # named only in the skip list
            status, reason = "skipped", ", ".join(sorted(reasons[name]))
        elif name not in requested:  # findings under a name the results list does not have
            status, reason = "success", None
        if found is None and status in ("success", "skipped"):
            status, reason = "missing", "the scan's findings could not be read"
        ran = (status == "success" or (status == "skipped" and name in counts))
        coverage = (result or {}).get("coverageState")
        out[name] = {"requested": name in requested, "status": status, "reason": reason,
                     "coverage": coverage if isinstance(coverage, str) else None,
                     **{s: (counts.get(name, {}).get(s, 0) if ran else None) for s in SEVERITIES}}
    return out


def ch_ran(data: dict, scanners: dict) -> bool:
    """Whether the scan counts. A requested scanner that errored does not stop the others
    from counting (operator's decision, 2026-12-21; the same rule for both arms). The scan
    does not count if it did not complete, if a requested scanner is missing or skipped for
    any reason but having no files of its kind, if the findings or the skip list are
    unreadable, or if a scanner errored and none of the requested ones succeeded (a scanner the platform added
    cannot stand in for the configured set)."""
    if _object(data.get("scan")).get("status") != "completed" \
            or not ch_requested(data) \
            or not ch_skips(data)[1] or ch_findings(data) is None:
        return False
    reasons = ch_reasons(data)
    asked = {n: s for n, s in scanners.items() if s["requested"]}
    for name, s in asked.items():
        given = reasons.get(name, set())
        if s["status"] == "errored":  # whatever it gives as the reason, the others count
            continue
        if s["status"] == "missing" or (s["status"] == "skipped" and not given) \
                or not given <= CH_ALLOWED_SKIPS:
            return False
    return (all(s["status"] != "errored" for s in scanners.values())
            or any(s["status"] == "success" for s in asked.values()))


def ch_counts(raw: Path) -> dict:
    """Code Hardener findings by severity, every finding status included: the sum over the
    scanners that ran. `errored_scanners` names those that crashed, and `complete` is true
    only if the scan counts, none did and nothing was left unread, so a partial total never
    looks like a full one."""
    data = json.loads(raw.read_text())
    scanners = ch_scanners(data)
    ran = ch_ran(data, scanners)
    errored = sorted(n for n, s in scanners.items() if s["status"] == "errored")
    unread = not ch_shown_whole(data) or any(
        given - CH_HARMLESS_SKIPS for given in ch_reasons(data).values())
    out = _empty(ran, data.get("tool_version"), f"scans/{raw.name}")
    if ran:
        for sev in SEVERITIES:
            out[sev] = sum(s[sev] or 0 for s in scanners.values())
    return {**out, "complete": ran and not errored and not unread, "errored_scanners": errored,
            "scanners": scanners}


def ch_counts_1_0(raw: Path) -> dict:
    """The score a 1.0 record has for this output: every requested scanner had to succeed or
    have no files, and every finding counted. Only for checking a record before an upgrade."""
    data = json.loads(raw.read_text())
    scan, requested, skipped = data.get("scan") or {}, data.get("requested_scanners"), data.get("skipped_scanners")
    status = {r.get("scanner"): r.get("status") for r in scan.get("scannerResults") or []}
    ran = scan.get("status") == "completed" and bool(requested) and isinstance(skipped, list)
    no_files = {s.get("scanner") for s in skipped if s.get("skipReason") in CH_ALLOWED_SKIPS} if ran else set()
    ran = ran and all(status.get(n) == "success" or status.get(n) == "skipped" and n in no_files for n in requested)
    out = _empty(ran, data.get("tool_version"), f"scans/{raw.name}")
    for finding in data.get("findings", []) if ran else []:
        sev = (finding.get("severity") or "info").lower()
        out[sev if sev in SEVERITIES else "info"] += 1
    return out


def ch_not_run() -> dict:
    return {**_empty(False, None, None), "complete": False, "errored_scanners": [], "scanners": {}}


def scanner_scores(scans: Path) -> dict:
    """Counts for the three scanners from whatever raw output was saved; a tool whose
    output is absent did not run (ran false, counts null)."""
    meta_path = scans / "scanners.json"
    meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    ch = scans / "code-hardener.json"
    zap = scans / "zap.json"
    nuc = scans / "nuclei.jsonl"
    return {
        "code_hardener": ch_counts(ch) if ch.exists() else ch_not_run(),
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
