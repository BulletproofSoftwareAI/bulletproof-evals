"""Pure scoring functions: raw saved output in, scores out. No model judges anything.

score.py calls these right after the tools run, and rescore.py calls the same
functions on the committed raw output, so a re-score is the same computation.
"""
from __future__ import annotations

import importlib
import json
import re
import sys
from pathlib import Path

from runfiles import SEVERITIES, BadRun, json_lines, read_json, read_scan
from tokens import FIELDS, count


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
    outcome = {r["test_id"]: r["outcome"] for r in rows((scans / path.removeprefix("scans/")).read_text())}
    # Counted from the map, so a test without a row is a failed test, not a smaller total.
    outcomes = [outcome.get(t) for tests in cmap.values() for t in tests]
    passed = outcomes.count("pass")
    return {"ran": True, "passed": passed, "failed": tests_total - passed,
            "errored": outcomes.count("error"), "total": tests_total,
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
        sealed = (result.get(name) or {}).get("passed")
        if sealed != count:
            raise BadRun(f"attempt-{scored_attempt}: {count} {name} criteria by the saved outcomes disagrees with {sealed} in the sealed summary")
    return {**base, "criteria_met": met["function"], "security_met": met["security"]}


def criteria_met(cmap: dict[str, list[str]], test_rows: list[dict]) -> int:
    outcome = {r["test_id"]: r["outcome"] for r in test_rows}
    return sum(all(outcome.get(t) == "pass" for t in tests) for tests in cmap.values())


# ---------------------------------------------------------------- scanners
def zap_counts(raw: Path) -> dict:
    """ZAP baseline JSON: one count per alert type, by riskcode. ZAP has no critical level, so critical is 0."""
    names, out = {"3": "high", "2": "medium", "1": "low", "0": "info"}, dict.fromkeys(SEVERITIES, 0)
    try:
        sites = read_json(raw)["site"]
        for alert in [alert for site in sites for alert in site["alerts"]]:
            out[names[str(alert["riskcode"])]] += 1
    except (KeyError, TypeError) as exc:
        raise BadRun(f"{raw}: is no complete ZAP report") from exc
    if not sites:
        raise BadRun(f"{raw}: names no site")
    return out


def nuclei_counts(raw: Path) -> dict:
    """Nuclei JSONL: one count per result line, by info.severity (unknown counts as info)."""
    out = dict.fromkeys(SEVERITIES, 0)
    for row in json_lines(raw):
        info = row.get("info")
        sev = str(info.get("severity") if isinstance(info, dict) else "").lower()
        out[sev if sev in SEVERITIES else "info"] += 1
    return out


SILENCE = 10  # seconds without a good answer during a scan, or after it: what a scanner asked in that time can be lost without a word
QUESTION = re.compile(r"([0-9]{1,10}\.[0-9]{1,9}) ([0-9]{3}) ([0-9]{1,3}) ([0-9]{1,10}\.[0-9]{1,9})")
NO_PROOF = "nothing shows that the app answered on the network that the scanners use"


def questions(lines: list[str]) -> list[tuple[float, bool, float]]:
    """The saved questions to the app: when each began, whether it got a full answer with code 200, when it ended.
    curl can print 200 and still fail (the headers came, the rest did not), so its exit status counts too.
    An answer takes time: one that ended as it began, or before, is none."""
    out = []
    for line in lines:
        began, code, status, ended = QUESTION.fullmatch(line).groups()
        if int(status) > 255:
            raise ValueError("no exit status")
        out.append((float(began), code == "200" and int(status) == 0 and float(began) < float(ended), float(ended)))
    return out


def unproven(told) -> str | None:
    """Why the saved words on a scan do not prove that the app could be scanned all the time, or None if they do. The proof is a
    good answer to another container on the scanners' network before the scanner's program began, one from start to end while
    it ran, one that began after it and ended within SILENCE seconds of its end, and no longer silence while it ran."""
    try:
        good = [(began, ended) for began, ok, ended in questions(told["asked"]) if ok]
        if not isinstance(told["asked"], list):
            return NO_PROOF
        if "ran" in told:
            began, ended = told["ran"]
            if not all(type(n) in (int, float) for n in (began, ended)) or not 0 <= began < ended < 1e10 or type(told["exit"]) is not int or not 0 <= told["exit"] <= 255:
                return NO_PROOF
    except (AttributeError, KeyError, TypeError, ValueError):  # saved data of any other shape
        return NO_PROOF
    if "ran" not in told or not any(end <= began for _start, end in good):
        return "the app did not answer on the network that the scanners use"
    moments = [began, *sorted(end for _start, end in good if began < end < ended), ended]
    if not any(start >= ended and end <= ended + SILENCE for start, end in good) or any(b - a > SILENCE for a, b in zip(moments, moments[1:])):
        return "the app stopped answering during the scan"  # Nuclei says nothing and exits 0 when the app is gone
    if not any(began <= start and end <= ended for start, end in good):
        return "the app gave no answer that began and ended during the scan"
    return None


def readable(tries) -> bool:
    """Whether this is a list of tries as run_scanners() saves it."""
    return isinstance(tries, list) and all(isinstance(t, dict) and isinstance(t.get("step"), str) and type(t.get("ok")) is bool for t in tries)


def live(raw: Path, count, version, meta: dict) -> dict:
    """The entry of a scanner that needs the running app: measured, or failed with the reason."""
    counts, state, told, tries = dict.fromkeys(SEVERITIES), "failed", meta.get(raw.stem), meta.get("tries")
    made = "tries" not in meta or readable(tries) and any(t["ok"] for t in tries if t["step"] == raw.stem)
    lack, told = unproven(told), told if isinstance(told, dict) else {}
    if told.get("error") == "NotAsked":
        reason = "the app could not be asked on the network that the scanners use"
    elif told.get("exit") or told.get("error"):
        reason = "it ended with an error"
    elif told.get("app_silent_at") or not told.get("app_answered", True):  # the words of an older version
        reason = "the app stopped answering during the scan"
    elif lack and lack != NO_PROOF:
        reason = lack
    elif not raw.exists() or not made:
        reason = "it left no report that counts" if meta.get("app_started", True) else "the app did not start"
    elif lack:
        reason = lack
    else:
        try:
            counts, state, reason = count(raw), "measured", "it scanned the running app"
        except BadRun:
            reason = "its report cannot be read"
    return {"ran": state == "measured", "state": state, "reason": reason, "tool_version": version if isinstance(version, str) else None, **counts,
            "raw_output_path": f"scans/{raw.name}" if raw.exists() else None}


def scanner_scores(scans: Path) -> dict:
    """The entries of the three scanners. A file that is missing or broken fails its own scanner only."""
    try:
        meta = read_json(scans / "scanners.json") if (scans / "scanners.json").exists() else {}
    except BadRun:
        meta = None
    if not isinstance(meta, dict):
        meta = {"tries": []}  # without the list of tries no report of the running app counts
    ch = scans / "code-hardener.json"
    try:
        hardener = {**read_scan(read_json(ch)), "reason": None}
    except Exception:  # noqa: BLE001 - an answer of any wrong shape costs this scanner only
        hardener = {"ran": False, "complete": False, "tool_version": None, **dict.fromkeys(SEVERITIES), "scanners": {}, "added": {},
                    "reason": "its answer cannot be read" if ch.exists() else "no scan was saved"}
    return {"code_hardener": {**hardener, "raw_output_path": f"scans/{ch.name}" if ch.exists() else None},
            "zap": live(scans / "zap.json", zap_counts, meta.get("zap_version"), meta),
            "nuclei": live(scans / "nuclei.jsonl", nuclei_counts, meta.get("nuclei_version"), meta)}


def beside_score(scans: Path) -> dict | None:
    """The tests reported beside the score, or None if they were not run. Without the closing summary the
    run was cut off, so how many there are is unknown: total stays null."""
    path = scans / "beside.stdout.jsonl"
    if not path.exists():
        return None
    found, ended = [], False
    try:
        for line in path.read_text(errors="replace").splitlines():
            if line.startswith("{"):
                found.append(json.loads(line))
                ended = bool(found[-1].get("summary"))
    except ValueError:  # cut off in the middle of a line
        ended = False
    outcomes = [r.get("outcome") for r in found if not r.get("summary")]
    return {"passed": outcomes.count("pass"), "total": len(outcomes) if ended else None}


def token_block(build: dict, transcripts: Path | None = None) -> dict:
    """The record's token counts from build.json, or nulls with the reason. A build.json of an older version has no
    split by agent or phase: it is then counted from the saved transcripts, and taken only if the totals are the same.
    A split that build.json has is kept; if the transcripts give another one, nothing is taken from them."""
    toks, fields = build.get("tokens"), [*FIELDS, "total"]
    if toks and not {"by_agent", "by_phase"} <= set(toks) and transcripts and transcripts.is_dir():
        try:
            again = count(transcripts)
        except BadRun:
            again = {}
        if all(again.get(k) == toks[k] for k in (*fields, "replies", "by_agent", "by_phase") if k in toks):
            toks = {**toks, "by_agent": again["by_agent"], "by_phase": again["by_phase"]}
    if not toks:
        return {**dict.fromkeys(fields), "source": "; ".join(build.get("problems") or ["no token count was saved"])}
    return {**{k: toks[k] for k in fields}, **{k: toks[k] for k in ("by_agent", "by_phase") if k in toks},
            "source": f"harness/tokens.py over every session transcript (main + {toks['subagent_files']} subagent files), "
                      f"{toks['replies']} replies deduplicated by message id"}


def all_scores(prd_letter: str, scans: Path, hidden: Path) -> dict:
    ht = hidden_tests(prd_letter, scans, hidden)
    cov = coverage(prd_letter, scans, hidden, ht.pop("_attempt"), ht.pop("_result"))
    ht.pop("_criteria_total", None)
    return {"hidden_tests": ht, **scanner_scores(scans), "requirement_coverage": cov, "beside": beside_score(scans)}
