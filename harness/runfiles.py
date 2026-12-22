"""The reader of a run's scans, reports and transcripts, and the only writer of its records.

Collectors save every answer as it came. Everything that counts reads it through here, so a file is
judged once, by one rule: what cannot be read or contradicts itself is an error with a name, never a
smaller number. Raw text of a tool never goes into a record, only a reason in our own words.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "info")
LOGIN = re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}")
NO_FILES = "no_matching_files"
# Scanners our own request left out: outside the profile, no consent to send code to a model, no address to scan.
NOT_CHOSEN = {"not_in_profile", "llm_not_opted_in", "no_target_url"}


class BadRun(Exception):
    """A run file that cannot be read or must not be written; the message names it."""


def read_text(path: Path) -> str:
    try:
        if path.is_symlink():
            raise BadRun(f"{path}: is a link")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BadRun(f"{path}: cannot be read ({type(exc).__name__})") from exc


def read_json(path: Path):
    try:
        return json.loads(read_text(path))
    except ValueError as exc:
        raise BadRun(f"{path}: is not complete JSON") from exc


def json_lines(path: Path):
    """The objects of a JSONL file, one line at a time, so that a huge file never sits in memory."""
    try:
        if path.is_symlink():
            raise BadRun(f"{path}: is a link")
        with path.open("rb") as handle:
            for number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError as exc:
                    raise BadRun(f"{path}: line {number} is not JSON") from exc
                if not isinstance(row, dict):
                    raise BadRun(f"{path}: line {number} is not an object")
                yield row
    except OSError as exc:
        raise BadRun(f"{path}: cannot be read ({type(exc).__name__})") from exc


def tree_files(root: Path, suffix: str) -> list[Path]:
    """Every file under root with the suffix, sorted. A link or a folder that cannot be listed is an error."""
    def stop(exc):
        raise BadRun(f"{exc.filename}: cannot be listed ({type(exc).__name__})") from exc
    found = []
    for folder, folders, names in os.walk(root, onerror=stop, followlinks=False):
        for name in folders + names:
            path = Path(folder) / name
            if path.is_symlink() and (name in folders or name.endswith(suffix)):
                raise BadRun(f"{path}: is a link")
        found += [Path(folder) / n for n in names if n.endswith(suffix)]
    return sorted(found)


def digest(root: Path) -> str:
    """One SHA-256 over a build: name, kind and content of every entry, whether it can be run, and where a link points.
    No link is followed."""
    def stop(exc):
        raise BadRun(f"{exc.filename}: cannot be listed ({type(exc).__name__})") from exc
    total = hashlib.sha256()
    for path in sorted(Path(folder) / n for folder, folders, names in os.walk(root, onerror=stop) for n in folders + names):
        mode = path.lstat().st_mode
        link, content = stat.S_ISLNK(mode), b""
        if link or stat.S_ISREG(mode):
            content = os.fsencode(os.readlink(path)) if link else path.read_bytes()
        entry = (str(path.relative_to(root)), stat.S_IFMT(mode), not link and mode & 0o111, hashlib.sha256(content).hexdigest())
        total.update(repr(entry).encode())
    return total.hexdigest()


def checksums(folder: Path, base: Path) -> dict[str, str]:
    """The SHA-256 of every file under folder: the raw answers stay on the machine, the record names them."""
    return {str(p.relative_to(base)): hashlib.sha256(p.read_bytes()).hexdigest() for p in tree_files(folder, "")}


def read_scan(raw: dict) -> dict:
    """The scan as the record holds it. Each scanner is `measured` (only then with numbers),
    `nothing_to_measure` or `failed`, with the reason in one sentence. A count holds every finding;
    `dismissed` says how many of them the platform dismissed. Totals hold the requested scanners
    that measured; what the platform added is under `added`."""
    requested = raw.get("requested_scanners")
    if not isinstance(requested, list) or not requested or not all(isinstance(n, str) for n in requested):
        raise BadRun("the saved scan does not name its requested scanners")
    scan = raw["scan"] if isinstance(raw.get("scan"), dict) else {}
    rows = [r for r in scan.get("scannerResults") or [] if isinstance(r, dict) and isinstance(r.get("scanner"), str)]
    skips = raw.get("skipped_scanners")
    fault = _scan_fault(raw, scan, rows, skips)
    by_name = {r["scanner"]: r for r in rows}

    def entry(name):
        if fault:
            return _entry("failed", f"the answer for the whole scan is unusable: {fault}")
        listed = {s["skipReason"] for s in skips if s["scanner"] == name}
        return _scanner(name, by_name.get(name), listed, [f for f in raw["findings"] if f["scanner"] == name])
    scanners = {name: entry(name) for name in requested}
    added = {name: entry(name) for name, r in sorted(by_name.items()) if name not in scanners
             and not (r.get("status") == "skipped" and r.get("skipReason") in NOT_CHOSEN | {NO_FILES})}
    measured = [s for s in scanners.values() if s["state"] == "measured"]
    return {"ran": bool(measured), "complete": all(s["state"] != "failed" for s in scanners.values()),
            "tool_version": raw.get("tool_version"),
            **{s: sum(m[s] for m in measured) if measured else None for s in SEVERITIES},
            "scanners": scanners, "added": added}


def _entry(state: str, reason: str, counts: dict | None = None) -> dict:
    return {"state": state, "reason": reason, **(counts or dict.fromkeys((*SEVERITIES, "dismissed")))}


def _scan_fault(raw, scan, rows, skips) -> str | None:
    """Why no number of this scan can be trusted, or None."""
    findings = raw.get("findings")
    if scan.get("status") != "completed":
        return "it did not complete"
    if not raw.get("scan_id") or scan.get("id") != raw["scan_id"]:
        return "its status belongs to another scan"
    if len(rows) != len(scan.get("scannerResults") or []) or not rows or len({r["scanner"] for r in rows}) != len(rows):
        return "its list of scanner results is malformed"
    if not isinstance(skips, list) or not all(isinstance(s, dict) and isinstance(s.get("scanner"), str)
                                              and isinstance(s.get("skipReason"), str) and s["skipReason"] for s in skips):
        return "its list of skipped scanners is malformed"
    if not isinstance(findings, list) or not all(
            isinstance(f, dict) and f.get("id") and f.get("scanId") == raw["scan_id"] and f.get("severity") in SEVERITIES
            and isinstance(f.get("scanner"), str) and isinstance(f.get("status"), str) for f in findings):
        return "a finding is malformed or belongs to another scan"
    if len({f["id"] for f in findings}) != len(findings):
        return "a finding is listed twice"
    if {f["scanner"] for f in findings} - {r["scanner"] for r in rows if r.get("status") != "skipped"}:
        return "a finding names a scanner that has no result of its own"
    opened = [f for f in findings if f["status"] == "open"]
    if scan.get("findingsCount") != {s: sum(f["severity"] == s for f in opened) for s in SEVERITIES}:
        return "its findings do not add up to its own summary"
    if (scan.get("dispositionsSummary") or {}).get("totalDismissed") != len(findings) - len(opened):
        return "its dismissed findings do not add up to its own summary"
    return None


def _scanner(name: str, row: dict | None, listed: set, findings: list) -> dict:
    if row is None:
        return _entry("failed", "the scan has no result for it")
    reasons = listed | ({row["skipReason"]} if row.get("skipReason") else set())
    if row.get("status") == "skipped":
        if reasons == {NO_FILES} and not findings:
            return _entry("nothing_to_measure", "the build has no files of its kind")
        return _entry("failed", "it was skipped, and not only because the build has no files of its kind")
    if row.get("status") != "success" or row.get("error") not in (None, ""):
        return _entry("failed", "it ended with an error; the text is in the raw file")
    opened = [f for f in findings if f["status"] == "open"]
    if reasons:
        return _entry("failed", "it is reported as both run and skipped")
    if row.get("findingsCount") != len(opened):
        return _entry("failed", "its findings do not match its own count")
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES} | {"dismissed": len(findings) - len(opened)}
    if name == "trivy":  # it counts targets, not files, so the platform never calls it measured
        targets = (row.get("evidence") or {}).get("targetsAnalyzed")
        if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
            return _entry("failed", "it does not say what it read")
        read = [t for t in targets if not t.startswith("Loose File License")]  # neither a dependency list nor a configuration
        if not read and not findings:
            return _entry("nothing_to_measure", "the build has no dependency list and no configuration file it reads")
        docker = [t for t in read if "Dockerfile" in t]
        what = f"it read {len(read)} target(s)" + (f", {len(docker)} of them a Dockerfile" if docker else "")
        return _entry("measured", what + ("; there was no dependency list" if len(docker) == len(read) else ""), counts)
    files = row.get("filesScanned")
    if row.get("coverageState") != "measured" or type(files) is not int or files < 0:
        return _entry("failed", "it reports success but not how many files it read")
    if files == 0:
        return _entry("failed", "it has findings but read no file") if findings else _entry("nothing_to_measure", "it found no file to read")
    return _entry("measured", f"it read {files} file(s)", counts)


def keep_earlier(*paths: Path) -> None:
    """Set the files of an earlier try aside as <name>.try-<k>, so a repeat neither replaces nor inherits them."""
    for path in filter(Path.exists, paths):
        k = len(list(path.parent.glob(f"{path.stem}.try-*{path.suffix}"))) + 1
        path.replace(path.with_name(f"{path.stem}.try-{k}{path.suffix}"))


def write_new(files: dict[Path, object]) -> None:
    """Write JSON files that do not exist yet: all of them, or none if one is refused."""
    texts = {}
    for path, content in files.items():
        text = json.dumps(content, indent=2, ensure_ascii=False) + "\n"
        if LOGIN.search(text):
            raise BadRun(f"{path}: not written, it would hold text shaped like a login")
        if path.exists() or path.is_symlink():
            raise BadRun(f"{path}: not written, it exists already")
        texts[path] = text
    for path, text in texts.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as handle:
            handle.write(text)
